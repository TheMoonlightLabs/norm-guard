// norm_guard_tool.mjs — Pi extension for auditing policy text via norm-guard
export default function (pi) {
  pi.registerTool({
    name: "norm_guard_audit",
    label: "Norm-Guard Policy Audit",
    description: "Audit policy or prompt text for AI safety & governance risks using the live norm-guard Worker.",
    parameters: {
      type: "object",
      properties: {
        text: { type: "string", description: "Policy or prompt text to audit" }
      },
      required: ["text"]
    },
    async execute(_toolCallId, params) {
      const res = await fetch("https://an-sam-norm-guard.moonlightlabs.workers.dev/api/audit/policy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: params.text })
      });
      const data = await res.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
        details: data
      };
    }
  });
}
