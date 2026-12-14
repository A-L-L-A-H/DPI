import test from "node:test";
import assert from "node:assert/strict";
import { buildBgpTarget } from "./bgpProxy.js";

test("strips the /api/bgp prefix and keeps the rest plus query", () => {
  assert.equal(
    buildBgpTarget("http://localhost:8082", "/api/bgp/status?peer=1"),
    "http://localhost:8082/api/status?peer=1"
  );
});

test("rejects paths outside /api/bgp", () => {
  assert.equal(buildBgpTarget("http://localhost:8082", "/api/v1/stats"), null);
  assert.equal(buildBgpTarget("http://localhost:8082", "/api/bgp/../secrets"), null);
});

test("trims a trailing slash from the base url", () => {
  assert.equal(
    buildBgpTarget("http://host:8082/", "/api/bgp/routes"),
    "http://host:8082/api/routes"
  );
});
