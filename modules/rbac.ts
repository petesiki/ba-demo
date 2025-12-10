import {ZuploContext, ZuploRequest} from "@zuplo/runtime";

type MyPolicyOptionsType = {
  role: string;
};

export default async function policy(
  request: ZuploRequest,
  context: ZuploContext,
  options: MyPolicyOptionsType,
  policyName: string
) {
  // your policy code goes here, and can use the options to perform any
  // configuration
  // See the docs: https://www.zuplo.com/docs/policies/custom-code-inbound

  // if the api key has a roles property and that propery includes "admin"
  if (request.user.data.roles.includes(options.role)) {
    return request;
  }

  return new Response("Florian says you need to upgrade to admin!", {status: 403});
}
