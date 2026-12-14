# Copyright 2019-2026 SURF.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from collections.abc import Callable, Iterable, Iterator
from enum import StrEnum, auto
from itertools import chain
from typing import Any

import asyncstdlib
import strawberry
import structlog
from fastapi import HTTPException
from graphql import (
    FieldNode,
    FragmentDefinitionNode,
    FragmentSpreadNode,
    GraphQLObjectType,
    GraphQLResolveInfo,
    GraphQLSchema,
    InlineFragmentNode,
    SelectionSetNode,
    is_abstract_type,
    type_from_ast,
)
from graphql.pyutils import Path
from starlette.requests import Request
from strawberry import BasePermission
from strawberry.fastapi import BaseContext
from strawberry.types import Info
from strawberry.types.fields.resolver import StrawberryResolver
from strawberry.types.info import RootValueType

from oauth2_lib.fastapi import AuthManager, HttpBearerExtractor, OIDCUserModel
from oauth2_lib.settings import oauth2lib_settings

logger = structlog.get_logger(__name__)


class OauthContext(BaseContext):
    def __init__(
        self,
        auth_manager: AuthManager,
    ):
        self.auth_manager = auth_manager
        super().__init__()

    @asyncstdlib.cached_property
    async def get_current_user(self) -> OIDCUserModel | None:
        """Retrieve the OIDCUserModel once per graphql request.

        Note:
            This function should not raise exceptions, otherwise it will not be cached.
        """
        if not isinstance(self.request, Request):  # it could be None or a WebSocket
            logger.debug("Can't retrieve OIDCUserModel without a starlette Request", request_type=type(self.request))
            return None

        if not oauth2lib_settings.OAUTH2_ACTIVE:
            logger.debug("Not retrieving OIDCUserModel because OAUTH2_ACTIVE=False")
            return None

        try:
            http_bearer_extractor = HttpBearerExtractor(auto_error=False)
            http_authorization_credentials = await http_bearer_extractor(self.request)

            token = http_authorization_credentials.credentials if http_authorization_credentials else None
            return await self.auth_manager.authentication.authenticate(self.request, token)
        except HTTPException as exc:
            logger.debug("User is not authenticated", status_code=exc.status_code, detail=exc.detail)
            return None


OauthInfo = Info[OauthContext, RootValueType]


class UnresolvablePathError(Exception):
    """The field names along a resolver path could not be resolved from the operation."""


def get_path_as_string(path: Path) -> str:
    """Join the keys of a graphql-core ``Path``.

    Warning:
        ``Path.key`` is the response key, which is the client-chosen alias when one is given. Never use the result
        of this function for authorization decisions; use ``get_field_path`` instead.
    """
    if path.prev:
        return f"{get_path_as_string(path.prev)}/{path.key}"
    return f"{path.key}"


def _path_entries(path: Path | None) -> list[Path]:
    """Return the entries of a ``Path`` from the root to the leaf."""
    return [*_path_entries(path.prev), path] if path else []


def _fragment_applies(
    schema: GraphQLSchema, fragment: InlineFragmentNode | FragmentDefinitionNode, type_name: str
) -> bool:
    """Whether the selections of ``fragment`` are executed for an object of runtime type ``type_name``."""
    if not fragment.type_condition:
        return True
    conditional_type = type_from_ast(schema, fragment.type_condition)
    runtime_type = schema.get_type(type_name)
    if conditional_type is runtime_type:
        return True
    return (
        is_abstract_type(conditional_type)
        and isinstance(runtime_type, GraphQLObjectType)
        and schema.is_sub_type(conditional_type, runtime_type)
    )


def _field_nodes_for_key(
    raw_info: GraphQLResolveInfo,
    selection_set: SelectionSetNode,
    type_name: str,
    response_key: str,
    visited_fragments: set[str],
) -> Iterator[FieldNode]:
    """Yield the field nodes in ``selection_set`` (including fragments) that produce ``response_key``.

    ``visited_fragments`` is shared by all calls that collect the nodes for one ``response_key`` and ``type_name``, as
    in graphql-core's ``collect_fields``. A fragment yields the same nodes wherever it is spread, so spreading it
    again is skipped. Without this, repeated spreads of nested fragments (``fragment A { ...B ...B }``,
    ``fragment B { ...C ...C }``, ...) would be expanded exponentially many times.
    """
    for selection in selection_set.selections:
        if isinstance(selection, FieldNode):
            if (selection.alias or selection.name).value == response_key:
                yield selection
        elif isinstance(selection, InlineFragmentNode):
            if _fragment_applies(raw_info.schema, selection, type_name):
                yield from _field_nodes_for_key(
                    raw_info, selection.selection_set, type_name, response_key, visited_fragments
                )
        elif isinstance(selection, FragmentSpreadNode):
            name = selection.name.value
            fragment = raw_info.fragments.get(name)
            if fragment and name not in visited_fragments and _fragment_applies(raw_info.schema, fragment, type_name):
                visited_fragments.add(name)
                yield from _field_nodes_for_key(
                    raw_info, fragment.selection_set, type_name, response_key, visited_fragments
                )


def _field_names(raw_info: GraphQLResolveInfo) -> list[str | int]:
    """Resolve the resolver path to schema field names, ignoring client aliases.

    ``info.path`` holds response keys (aliases). Each string key is looked up in the parent's selection sets of the
    operation, taking fragments into account, to find the field it is an alias for. List indices are kept as-is.

    Raises:
        UnresolvablePathError: when a path entry cannot be matched to a field in the operation.
    """
    names: list[str | int] = []
    selection_sets: Iterable[SelectionSetNode] = [raw_info.operation.selection_set]
    for entry in _path_entries(raw_info.path):
        if isinstance(entry.key, int):
            names.append(entry.key)
            continue
        if not entry.typename:
            raise UnresolvablePathError(f"Path entry {entry.key!r} has no parent type")
        visited_fragments: set[str] = set()
        nodes = list(
            chain.from_iterable(
                _field_nodes_for_key(raw_info, selection_set, entry.typename, entry.key, visited_fragments)
                for selection_set in selection_sets
            )
        )
        field_names = {node.name.value for node in nodes}
        if len(field_names) != 1:
            raise UnresolvablePathError(f"Path entry {entry.key!r} resolves to fields {sorted(field_names)}")
        names.append(field_names.pop())
        selection_sets = [node.selection_set for node in nodes if node.selection_set]

    if not names or names[-1] != raw_info.field_name:
        raise UnresolvablePathError(f"Resolved path {names} does not end in field {raw_info.field_name!r}")
    return names


def get_field_path(info: OauthInfo) -> str:
    """Return the resolver path as schema field names joined by ``/``, e.g. ``subscriptions/page/0/customerId``.

    Unlike ``get_path_as_string(info.path)`` this is not influenced by aliases in the client's query.
    """
    return "/".join(str(name) for name in _field_names(info._raw_info))


def get_query_path(info: OauthInfo) -> str:
    service_name = oauth2lib_settings.SERVICE_NAME
    service_name_path = f"/{service_name}" if service_name else ""
    return f"{service_name_path}/{get_field_path(info)}/".lower()


def get_mutation_path(info: OauthInfo) -> str:
    service_name = oauth2lib_settings.SERVICE_NAME
    service_name_path = f"/{service_name}" if service_name else ""
    return f"{service_name_path}/{info.field_name}"


def skip_mutation_auth_checks() -> bool:
    is_exception = oauth2lib_settings.ENVIRONMENT in oauth2lib_settings.ENVIRONMENT_IGNORE_MUTATION_DISABLED
    logger.debug(
        "Mutations are disabled",
        OAUTH2_ACTIVE=oauth2lib_settings.OAUTH2_ACTIVE,
        OAUTH2_AUTHORIZATION_ACTIVE=oauth2lib_settings.OAUTH2_AUTHORIZATION_ACTIVE,
        MUTATIONS_ENABLED=oauth2lib_settings.MUTATIONS_ENABLED,
        is_exception=is_exception,
    )
    return is_exception


async def is_authenticated(info: OauthInfo) -> bool:
    """Check that the user has a valid and active authentication token."""
    current_user = await info.context.get_current_user
    return current_user is not None


async def is_authorized(info: OauthInfo, path: str, method: str) -> bool:
    """Check that the user is allowed to query/mutate this path."""
    context = info.context
    current_user = await context.get_current_user
    if not current_user:
        return False

    authorization_decision = await context.auth_manager.graphql_authorization.authorize(path, method, current_user)
    authorized = bool(authorization_decision)
    logger.debug(
        "Received graphql authorization decision",
        path=path,
        authorization_decision=authorization_decision,
        is_authorized=authorized,
    )

    return authorized


class ErrorType(StrEnum):
    """Subset of the ErrorType enum in nwa-stdlib."""

    NOT_AUTHENTICATED = auto()
    NOT_AUTHORIZED = auto()


class IsAuthenticatedForQuery(BasePermission):
    message = "User is not authenticated"
    error_extensions = {"error_type": ErrorType.NOT_AUTHENTICATED}

    async def has_permission(self, source: Any, info: OauthInfo, **kwargs) -> bool:  # type: ignore
        if not oauth2lib_settings.OAUTH2_ACTIVE:
            logger.debug(
                "Authentication disabled",
                OAUTH2_ACTIVE=oauth2lib_settings.OAUTH2_ACTIVE,
                OAUTH2_AUTHORIZATION_ACTIVE=oauth2lib_settings.OAUTH2_AUTHORIZATION_ACTIVE,
            )
            return True

        return await is_authenticated(info)


class IsAuthenticatedForMutation(BasePermission):
    message = "User is not authenticated"
    error_extensions = {"error_type": ErrorType.NOT_AUTHENTICATED}

    async def has_permission(self, source: Any, info: OauthInfo, **kwargs) -> bool:  # type: ignore
        mutations_active = oauth2lib_settings.OAUTH2_ACTIVE and oauth2lib_settings.MUTATIONS_ENABLED
        if not mutations_active:
            return skip_mutation_auth_checks()

        return await is_authenticated(info)


class IsAuthorizedForQuery(BasePermission):
    error_extensions = {"error_type": ErrorType.NOT_AUTHORIZED}

    async def has_permission(self, source: Any, info: OauthInfo, **kwargs) -> bool:  # type: ignore
        if not (oauth2lib_settings.OAUTH2_ACTIVE and oauth2lib_settings.OAUTH2_AUTHORIZATION_ACTIVE):
            logger.debug(
                "Authorization disabled",
                OAUTH2_ACTIVE=oauth2lib_settings.OAUTH2_ACTIVE,
                OAUTH2_AUTHORIZATION_ACTIVE=oauth2lib_settings.OAUTH2_AUTHORIZATION_ACTIVE,
            )
            return True

        try:
            path = get_query_path(info)
        except UnresolvablePathError as exc:
            logger.warning("Denying query: could not resolve the field path", error=str(exc))
            self.message = "User is not authorized to query this field"
            return False

        if await is_authorized(info, path, "QUERY"):
            return True

        self.message = f"User is not authorized to query `{path}`"
        return False


class IsAuthorizedForMutation(BasePermission):
    error_extensions = {"error_type": ErrorType.NOT_AUTHORIZED}

    async def has_permission(self, source: Any, info: OauthInfo, **kwargs) -> bool:  # type: ignore
        mutations_active = (
            oauth2lib_settings.OAUTH2_ACTIVE
            and oauth2lib_settings.OAUTH2_AUTHORIZATION_ACTIVE
            and oauth2lib_settings.MUTATIONS_ENABLED
        )
        if not mutations_active:
            return skip_mutation_auth_checks()

        path = get_mutation_path(info)
        if await is_authorized(info, path, "POST"):
            return True

        self.message = f"User is not authorized to execute mutation `{path}`"
        return False


def authenticated_field(
    description: str,
    resolver: StrawberryResolver | Callable | staticmethod | classmethod | None = None,
    deprecation_reason: str | None = None,
    permission_classes: list[type[BasePermission]] | None = None,
) -> Any:
    permissions = permission_classes if permission_classes else []
    return strawberry.field(
        description=description,
        resolver=resolver,  # type: ignore
        deprecation_reason=deprecation_reason,
        permission_classes=[IsAuthenticatedForQuery, IsAuthorizedForQuery] + permissions,
    )


def authenticated_mutation_field(
    description: str,
    resolver: StrawberryResolver | Callable | staticmethod | classmethod | None = None,
    deprecation_reason: str | None = None,
    permission_classes: list[type[BasePermission]] | None = None,
) -> Any:
    permissions = permission_classes if permission_classes else []
    return strawberry.field(
        description=description,
        resolver=resolver,  # type: ignore
        deprecation_reason=deprecation_reason,
        permission_classes=[IsAuthenticatedForMutation, IsAuthorizedForMutation] + permissions,
    )


def authenticated_federated_field(  # type: ignore
    description: str,
    resolver: StrawberryResolver | Callable | staticmethod | classmethod | None = None,
    deprecation_reason: str | None = None,
    requires: list[str] | None = None,
    permission_classes: list[type[BasePermission]] | None = None,
    **kwargs,
) -> Any:
    permissions = permission_classes if permission_classes else []
    return strawberry.federation.field(
        description=description,
        resolver=resolver,  # type: ignore
        deprecation_reason=deprecation_reason,
        permission_classes=[IsAuthenticatedForQuery, IsAuthorizedForQuery] + permissions,
        requires=requires,  # type: ignore
        **kwargs,
    )
