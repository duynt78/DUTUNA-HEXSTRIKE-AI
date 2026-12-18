import { describe, it, expect } from "vitest";
import { normalizeHostname } from "../src/policy";

describe("scope hostname validation", () => {
  it("accepts a plain public DNS hostname", () => expect(normalizeHostname("example.com")).toBe("example.com"));
  it("rejects URLs, ports, wildcard and local names", () => {
    for (const value of ["https://example.com","example.com:8443","*.example.com","localhost","127.0.0.1","foo.local"]) {
      expect(normalizeHostname(value)).toBeNull();
    }
  });
});
