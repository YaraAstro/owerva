import { describe, expect, it } from "vitest";
import { parseAuthSpec } from "../workers/browser/dist/auth-read.js";

const valid = {
  accountRef: "test-admin",
  loginPath: "/admin/login",
  protectedPaths: ["/admin"],
  authEndpoint: "https://project.supabase.co/auth/v1/token?grant_type=password",
  authBodyProfile: "supabase-password-json",
  formLocators: {
    email: { kind: "label", name: "Email address" },
    password: { kind: "label", name: "Password" },
    submit: { kind: "role-button", name: "Sign in" },
  },
};

describe("T32 typed login form locators", () => {
  it("accepts semantic labels and the default input-type profile", () => {
    expect(parseAuthSpec(valid)).toEqual(valid);
    expect(parseAuthSpec({ ...valid, formLocators: {
      email: { kind: "input-type", name: "email" },
      password: { kind: "input-type", name: "password" },
      submit: { kind: "submit-button", name: "submit" },
    } })).toBeDefined();
  });

  it("rejects malformed selectors and extra form fields before browser use", () => {
    expect(() => parseAuthSpec({ ...valid, formLocators: {
      ...valid.formLocators, email: { kind: "input-type", name: "password" },
    } })).toThrow();
    expect(() => parseAuthSpec({ ...valid, formLocators: {
      ...valid.formLocators, submit: { kind: "role-button", name: "Sign in\nsecret" },
    } })).toThrow();
    expect(() => parseAuthSpec({ ...valid, formLocators: {
      ...valid.formLocators, script: "alert(1)",
    } })).toThrow();
    expect(() => parseAuthSpec({ ...valid, formLocators: {
      ...valid.formLocators, password: { kind: "label", name: "Email address" },
    } })).toThrow();
  });
});
