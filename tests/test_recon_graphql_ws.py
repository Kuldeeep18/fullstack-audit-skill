"""Unit tests for GraphQL, WebSocket/CSWSH, and tRPC hotspot rules (#185)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"


def _scan(tmp_path: Path, filename: str, source: str) -> dict:
    """Write a single source file, run recon.py, and return hotspots dict."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    out_json = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(tmp_path), "--json", str(out_json)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(out_json.read_text(encoding="utf-8"))["hotspots"]


# --- GraphQL ---------------------------------------------------------------


def test_graphql_introspection_and_graphiql_flagged(tmp_path):
    hs_js = _scan(
        tmp_path / "js",
        "server.ts",
        (
            "import { ApolloServer } from '@apollo/server';\n"
            "const server = new ApolloServer({\n"
            "  typeDefs,\n"
            "  resolvers,\n"
            "  introspection: true,\n"
            "  playground: true,\n"
            "});\n"
        ),
    )
    assert "graphql-introspection-enabled" in hs_js
    locs = {hit["loc"] for hit in hs_js["graphql-introspection-enabled"]["hits"]}
    assert locs == {"server.ts:5", "server.ts:6"}
    assert "graphql-no-depth-limit" in hs_js
    assert hs_js["graphql-no-depth-limit"]["hits"][0]["loc"] == "server.ts:2"

    hs_py = _scan(
        tmp_path / "py",
        "app.py",
        (
            "from flask_graphql import GraphQLView\n"
            "app.add_url_rule('/graphql', view_func=GraphQLView.as_view('graphql', schema=schema, graphiql=True))\n"
        ),
    )
    assert "graphql-introspection-enabled" in hs_py
    assert hs_py["graphql-introspection-enabled"]["hits"][0]["loc"] == "app.py:2"


def test_graphql_protected_config_silent(tmp_path):
    hs = _scan(
        tmp_path,
        "safe_graphql.ts",
        (
            "import { ApolloServer } from '@apollo/server';\n"
            "import depthLimit from 'graphql-depth-limit';\n"
            "const server = new ApolloServer({\n"
            "  typeDefs,\n"
            "  resolvers,\n"
            "  introspection: process.env.NODE_ENV !== 'production',\n"
            "  graphiql: false,\n"
            "  validationRules: [depthLimit(5)],\n"
            "});\n"
        ),
    )
    assert "graphql-introspection-enabled" not in hs
    assert "graphql-no-depth-limit" not in hs


# --- WebSocket / CSWSH -----------------------------------------------------


def test_ws_wildcard_cors_flagged_single_and_multiline(tmp_path):
    hs_single = _scan(
        tmp_path / "single",
        "io.ts",
        (
            "import { Server } from 'socket.io';\n"
            "const io = new Server(httpServer, { cors: { origin: '*' } });\n"
        ),
    )
    assert "ws-wildcard-cors" in hs_single
    assert hs_single["ws-wildcard-cors"]["hits"][0]["loc"] == "io.ts:2"

    hs_multi = _scan(
        tmp_path / "multi",
        "io_multi.ts",
        (
            "import { Server } from 'socket.io';\n"
            "const io = new Server(httpServer, {\n"
            "  cors: {\n"
            "    origin: true,\n"
            "    credentials: true,\n"
            "  },\n"
            "});\n"
        ),
    )
    assert "ws-wildcard-cors" in hs_multi
    assert hs_multi["ws-wildcard-cors"]["hits"][0]["loc"] == "io_multi.ts:3"


def test_ws_no_origin_check_flagged_and_protected_silent(tmp_path):
    hs_unsafe = _scan(
        tmp_path / "unsafe",
        "ws.js",
        (
            "import { WebSocketServer } from 'ws';\n"
            "const wss = new WebSocketServer({ port: 8080 });\n"
            "wss.on('connection', (socket) => {\n"
            "  socket.on('message', console.log);\n"
            "});\n"
        ),
    )
    assert "ws-no-origin-check" in hs_unsafe
    assert hs_unsafe["ws-no-origin-check"]["hits"][0]["loc"] == "ws.js:2"

    hs_verify_client = _scan(
        tmp_path / "verify_client",
        "ws_safe.js",
        (
            "import { WebSocketServer } from 'ws';\n"
            "const wss = new WebSocketServer({\n"
            "  port: 8080,\n"
            "  verifyClient: ({ origin }) => origin === 'https://app.example.com',\n"
            "});\n"
        ),
    )
    assert "ws-no-origin-check" not in hs_verify_client

    hs_allowlist = _scan(
        tmp_path / "allowlist",
        "io_safe.ts",
        (
            "import { Server } from 'socket.io';\n"
            "const io = new Server(httpServer, {\n"
            "  cors: { origin: ['https://app.example.com'], credentials: true },\n"
            "});\n"
        ),
    )
    assert "ws-wildcard-cors" not in hs_allowlist


# --- tRPC ------------------------------------------------------------------


def test_trpc_public_mutation_flagged_single_and_multiline(tmp_path):
    hs = _scan(
        tmp_path,
        "router.ts",
        (
            "export const userRouter = router({\n"
            "  deleteAll: publicProcedure.mutation(async () => db.user.deleteMany()),\n"
            "  updateProfile: publicProcedure\n"
            "    .input(z.object({ name: z.string().min(1) }))\n"
            "    .mutation(async ({ input }) => db.user.update({ data: input })),\n"
            "});\n"
        ),
    )
    assert "trpc-public-mutation" in hs
    locs = {hit["loc"] for hit in hs["trpc-public-mutation"]["hits"]}
    assert locs == {"router.ts:2", "router.ts:3"}


def test_trpc_protected_and_query_silent(tmp_path):
    hs = _scan(
        tmp_path,
        "safe_router.ts",
        (
            "export const userRouter = router({\n"
            "  list: publicProcedure.query(() => db.user.findMany()),\n"
            "  deleteUser: protectedProcedure\n"
            "    .input(z.object({ id: z.string() }))\n"
            "    .mutation(({ input }) => db.user.delete({ where: { id: input.id } })),\n"
            "  customAuth: publicProcedure\n"
            "    .use(requireAdmin)\n"
            "    .mutation(() => db.secret.reset()),\n"
            "});\n"
        ),
    )
    assert "trpc-public-mutation" not in hs
