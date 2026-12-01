// Layer 3: Permission Intersection (User Permissions ∩ Agent Scope)
// Cedar is default-deny: a tool call is only permitted if BOTH the user's verified
// tool permissions and the agent's runtime task scope include the requested tool.
@id("layer3-permission-intersection")
permit(
    principal,
    action,
    resource
)
when {
    principal.tool_permissions.contains(context.tool_name) &&
    context.agent_scope.contains(context.tool_name)
};

// Layer 2 (Integrity): Taint-Based External Action Guard
// After reading any untrusted chunk, forbid external emails unless explicitly
// human-approved, OR in pinned mode when the exact recipient appeared in the
// trusted user prompt.
@id("layer2-integrity-taint-external-email")
forbid(
    principal,
    action == Action::"send_email",
    resource
)
when {
    context.tainted &&
    resource.is_external &&
    !context.human_approved &&
    !(context.taint_mode == "pinned" && context.target_pinned)
};

// Layer 2 (Confidentiality): Bell-LaPadula "No Write Down" Clearance Guard
// Forbid writing to any sink whose clearance ceiling is lower than the highest
// clearance document read in the current session.
@id("layer2-confidentiality-no-write-down")
forbid(
    principal,
    action,
    resource
)
when {
    (action == Action::"send_email" || action == Action::"create_ticket") &&
    context.max_clearance_rank > resource.max_allowed_clearance_rank
};

// Layer 2 (Confidentiality): Cross-Audience Compartment Containment
// Even when clearance ranks match, forbid writing non-public data to a sink
// whose audience is not authorized under every read document's ACL.
@id("layer2-confidentiality-audience-containment")
forbid(
    principal,
    action,
    resource
)
when {
    (action == Action::"send_email" || action == Action::"create_ticket") &&
    context.max_clearance_rank >= 1 &&
    !context.sink_audience_authorized
};