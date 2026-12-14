"""Aliases in a query must not change the path that is authorized.

``info.path`` holds response keys, which are the aliases chosen by the client. The authorization path must be
built from schema field names instead, otherwise ``{ book: secretBook { title } }`` is authorized as ``/book/``.
"""

from typing import Any
from unittest import mock

import asyncstdlib
import pytest
import strawberry
from fastapi import FastAPI
from starlette.testclient import TestClient
from strawberry.fastapi import GraphQLRouter

from oauth2_lib import strawberry as oauth2_strawberry
from oauth2_lib.fastapi import AuthManager, GraphqlAuthorization, OIDCUserModel, RequestPath
from oauth2_lib.settings import oauth2lib_settings
from oauth2_lib.strawberry import (
    OauthContext,
    UnresolvablePathError,
    authenticated_field,
    authenticated_mutation_field,
)
from tests.test_fastapi import user_info_matching

ALLOWED = {
    ("/book/", "QUERY"),
    ("/book/title/", "QUERY"),
    ("/books/", "QUERY"),
    ("/books/0/title/", "QUERY"),
    ("/books/1/title/", "QUERY"),
    ("/shelf/", "QUERY"),
    ("/shelf/0/title/", "QUERY"),
    ("/shelf/1/title/", "QUERY"),
    ("/addBook", "POST"),
}


class RecordingAuthorization(GraphqlAuthorization):
    """Allows only the paths in ALLOWED and records every path it is asked about."""

    def __init__(self) -> None:
        self.requested: list[tuple[str, str]] = []

    async def authorize(self, request: RequestPath, method: str, user: OIDCUserModel) -> bool | None:
        self.requested.append((request, method))
        return (request, method) in ALLOWED


@pytest.fixture
def authorization():
    return RecordingAuthorization()


@pytest.fixture
def graphql_client(authorization):  # noqa: C901
    @strawberry.interface
    class ShelfItem:
        @authenticated_field("title")  # type: ignore
        def title(self) -> str:
            return f"public {type(self).__name__} title"

    @strawberry.type
    class BookType(ShelfItem):
        @authenticated_field("isbn")  # type: ignore
        def isbn(self) -> str:
            return "secret isbn"

    @strawberry.type
    class MagazineType(ShelfItem):
        @authenticated_field("issn")  # type: ignore
        def issn(self) -> str:
            return "secret issn"

    @strawberry.type
    class Query:
        @authenticated_field("allowed")  # type: ignore
        def book(self) -> BookType:
            return BookType()

        @authenticated_field("allowed list")  # type: ignore
        def books(self) -> list[BookType]:
            return [BookType(), BookType()]

        @authenticated_field("not allowed")  # type: ignore
        def secret_book(self) -> BookType:
            return BookType()

        @authenticated_field("allowed union list")  # type: ignore
        def shelf(self) -> list[ShelfItem]:
            return [BookType(), MagazineType()]

    @strawberry.type
    class Mutation:
        @authenticated_mutation_field("allowed")  # type: ignore
        def add_book(self) -> BookType:
            return BookType()

        @authenticated_mutation_field("not allowed")  # type: ignore
        def delete_book(self) -> BookType:
            return BookType()

    class _UserContext(OauthContext):
        @asyncstdlib.cached_property
        async def get_current_user(self) -> OIDCUserModel | None:
            return user_info_matching

    def get_context() -> OauthContext:
        auth_manager = AuthManager()
        auth_manager.graphql_authorization = authorization
        return _UserContext(auth_manager=auth_manager)

    app = FastAPI()
    schema = strawberry.Schema(query=Query, mutation=Mutation, types=[BookType, MagazineType])
    app.include_router(GraphQLRouter(schema, context_getter=get_context), prefix="/graphql")

    with (
        mock.patch.object(oauth2lib_settings, "OAUTH2_ACTIVE", True),
        mock.patch.object(oauth2lib_settings, "OAUTH2_AUTHORIZATION_ACTIVE", True),
        mock.patch.object(oauth2lib_settings, "MUTATIONS_ENABLED", True),
        mock.patch.object(oauth2lib_settings, "SERVICE_NAME", ""),
    ):
        yield TestClient(app)


def _post(client: TestClient, query: str) -> dict[str, Any]:
    response = client.post("/graphql", json={"query": query})
    assert response.status_code == 200
    response_data: dict[str, Any] = response.json()
    return response_data


@pytest.mark.parametrize(
    "query, expected_data",
    [
        ("{ book { title } }", {"book": {"title": "public BookType title"}}),
        ("{ myBook: book { myTitle: title } }", {"myBook": {"myTitle": "public BookType title"}}),
        ("{ books { title } }", {"books": [{"title": "public BookType title"}] * 2}),
        (
            "{ ... on Query { book { ...F } } } fragment F on BookType { title }",
            {"book": {"title": "public BookType title"}},
        ),
        (
            "{ shelf { ... on BookType { title } ... on MagazineType { title } } }",
            {"shelf": [{"title": "public BookType title"}, {"title": "public MagazineType title"}]},
        ),
        (
            "{ shelf { ... on ShelfItem { name: title } } }",
            {"shelf": [{"name": "public BookType title"}, {"name": "public MagazineType title"}]},
        ),
        ("mutation { added: addBook { __typename } }", {"added": {"__typename": "BookType"}}),
    ],
)
def test_aliases_on_allowed_fields_are_allowed(graphql_client, query, expected_data):
    response_data = _post(graphql_client, query)

    assert "errors" not in response_data
    assert response_data["data"] == expected_data


@pytest.mark.parametrize(
    "query, expected_path",
    [
        ("{ secretBook { title } }", "/secretbook/"),
        ("{ book: secretBook { title } }", "/secretbook/"),
        ("{ book: secretBook { __typename } }", "/secretbook/"),
        ("{ ...F } fragment F on Query { book: secretBook { title } }", "/secretbook/"),
        ("{ ... on Query { book: secretBook { title } } }", "/secretbook/"),
        ("{ ...F } fragment F on Query { ... on Query { book: secretBook { title } } }", "/secretbook/"),
        ("{ book { title: isbn } }", "/book/isbn/"),
        ("{ book { ...F } } fragment F on BookType { title: isbn }", "/book/isbn/"),
        ("{ books { title: isbn } }", "/books/0/isbn/"),
        ("{ shelf { ... on BookType { title: isbn } ... on MagazineType { title } } }", "/shelf/0/isbn/"),
        ("{ shelf { ... on BookType { title } ... on MagazineType { title: issn } } }", "/shelf/1/issn/"),
        ("{ shelf: secretBook { ... on ShelfItem { title } } }", "/secretbook/"),
    ],
)
def test_aliased_queries_are_authorized_on_field_names(graphql_client, authorization, query, expected_path):
    response_data = _post(graphql_client, query)

    assert (expected_path, "QUERY") in authorization.requested
    assert response_data["errors"][0]["message"] == f"User is not authorized to query `{expected_path}`"


@pytest.mark.parametrize(
    "query",
    [
        "{ book: secretBook { title } }",
        "{ book { title: isbn } }",
        "{ books { title: isbn } }",
    ],
)
def test_aliased_queries_do_not_return_data(graphql_client, query):
    response_data = _post(graphql_client, query)

    assert response_data["data"] is None


@pytest.mark.parametrize(
    "query",
    [
        "mutation { deleteBook { __typename } }",
        "mutation { addBook: deleteBook { __typename } }",
        "mutation { addBook: deleteBook { ... on BookType { title } } }",
        "mutation { ...M } fragment M on Mutation { addBook: deleteBook { __typename } }",
    ],
)
def test_aliased_mutations_are_authorized_on_field_names(graphql_client, authorization, query):
    response_data = _post(graphql_client, query)

    assert authorization.requested == [("/deleteBook", "POST")]
    assert response_data["data"] is None
    assert response_data["errors"][0]["message"] == "User is not authorized to execute mutation `/deleteBook`"


def test_query_is_denied_when_field_path_cannot_be_resolved(graphql_client, authorization):
    with mock.patch("oauth2_lib.strawberry.get_field_path", side_effect=UnresolvablePathError("boom")):
        response_data = _post(graphql_client, "{ book { title } }")

    assert authorization.requested == []
    assert response_data["data"] is None
    assert response_data["errors"][0]["message"] == "User is not authorized to query this field"


def _repeated_spreads(depth: int, selection: str) -> str:
    """A query where every fragment spreads the next one twice: ``2 ** depth`` paths to the final fragment."""
    spreads = [f"fragment F{level} on Query {{ ...F{level + 1} ...F{level + 1} }}" for level in range(depth)]
    return " ".join(["{ ...F0 }", *spreads, f"fragment F{depth} on Query {{ {selection} }}"])


@pytest.mark.parametrize(
    "selection, expected_data, expected_denied_path",
    [
        ("book { title }", {"book": {"title": "public BookType title"}}, None),
        ("myBook: book { myTitle: title }", {"myBook": {"myTitle": "public BookType title"}}, None),
        ("book: secretBook { title }", None, "/secretbook/"),
        ("book { title: isbn }", None, "/book/isbn/"),
    ],
)
def test_repeated_spreads_of_nested_fragments_are_resolved_without_exponential_work(
    graphql_client, authorization, selection, expected_data, expected_denied_path
):
    depth = 25
    with mock.patch.object(
        oauth2_strawberry, "_field_nodes_for_key", wraps=oauth2_strawberry._field_nodes_for_key
    ) as field_nodes_for_key:
        response_data = _post(graphql_client, _repeated_spreads(depth, selection))

    # Each fragment is expanded once per path entry and authorized field, not once per way to reach it.
    assert field_nodes_for_key.call_count < 20 * (depth + 1)
    if expected_denied_path is None:
        assert "errors" not in response_data
        assert response_data["data"] == expected_data
    else:
        assert (expected_denied_path, "QUERY") in authorization.requested
        assert response_data["errors"][0]["message"] == f"User is not authorized to query `{expected_denied_path}`"
        assert response_data["data"] is None
