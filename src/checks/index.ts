import type { CheckPlugin } from "../types.js";
import { crDns01 } from "./cr-dns-01.js";
import { crEnv01 } from "./cr-env-01.js";
import { crStripe01 } from "./cr-stripe-01.js";
import { crStripe02 } from "./cr-stripe-02.js";
import { crSupa01 } from "./cr-supa-01.js";
import { crSupa02 } from "./cr-supa-02.js";
import { crSupa03 } from "./cr-supa-03.js";

export const FREE_CHECKS: readonly CheckPlugin[] = [
  crEnv01,
  crSupa01,
  crStripe01,
  crStripe02,
  crSupa02,
  crSupa03,
  crDns01,
];

export {
  crDns01,
  crEnv01,
  crStripe01,
  crStripe02,
  crSupa01,
  crSupa02,
  crSupa03,
};
