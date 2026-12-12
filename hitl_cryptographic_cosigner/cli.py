"""CLI for HITL Cryptographic Cosigner."""
import argparse
import json
import sys
from typing import List, Optional
from .core import ActionProposal, CosignError, HITLCosigner


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Out-of-band HITL HMAC-SHA256 cosigner & replay verifier")
    parser.add_argument("--action-id", default="act-demo-001")
    parser.add_argument("--agent-id", default="deploy-agent")
    parser.add_argument("--tool", default="rotate_prod_secret")
    parser.add_argument("--args-json", default='{"env":"prod","key_id":"k-42"}')
    parser.add_argument("--approver", default="security-oncall@corp.example")
    parser.add_argument("--secret", default="demo-signing-secret-key")
    parser.add_argument("--ttl", type=int, default=180)
    args = parser.parse_args(argv)

    try:
        parsed_args = json.loads(args.args_json)
        cosigner = HITLCosigner(signing_secret=args.secret)
        proposal = ActionProposal(
            action_id=args.action_id,
            agent_id=args.agent_id,
            tool_name=args.tool,
            arguments=parsed_args,
        )
        token = cosigner.cosign(proposal, approver_id=args.approver, ttl_seconds=args.ttl, now=1000)
        first_check = cosigner.verify(proposal, token, now=1010)
        replay_check = cosigner.verify(proposal, token, now=1011)
    except (CosignError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "token": token.to_dict(),
                "first_verify": first_check.to_dict(),
                "replay_verify": replay_check.to_dict(),
            },
            indent=2,
        )
    )
    return 0 if first_check.approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
