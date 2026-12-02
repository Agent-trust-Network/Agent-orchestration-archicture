// Agent Assurance M1: Cedar policies for the simulated ERP (ticket AA-008).
//
// STATIC FILE. Loaded and parsed once when the enforcement point starts. Nothing in this text is
// ever built from a request, a grant, a tool argument or any other caller-controlled value: those
// reach Cedar only as the request's principal, resource attributes and context (ADR-010).
//
// Permit-only over Cedar's default deny. There is no `forbid` here on purpose: a policy that hits
// an evaluation error is skipped, and a skipped forbid does not forbid (ADR-010). The enforcement
// point additionally treats ANY evaluation error as a deny, even when another permit matched.
//
// Request shape (built by services/erp_mcp/enforcer.py):
//   principal  Principal::"<principal id the token was issued to>"
//   action     Action::"po.create" | "po.submit" | "po.cancel" | "po.read"
//   resource   PurchaseOrder::"<po id, or 'new'>" with attributes
//                vendor_id, currency, total_minor     (create: computed from the tool arguments;
//                                                      otherwise: read from the ERP record)
//                stamped_grant_id, stamped_task_id    (existing orders only; the task is resolved
//                                                      by the authorization server, not the caller)
//   context    grant.delegate   entity reference to the grant's delegate
//              grant.task_id    the grant's task
//              grant.actions    actions the grant permits on purchase orders
//              constraints      the grant's constraints for THIS action; each key is optional:
//                               vendor_in, max_amount_minor, currency_in

@id("po-create-within-grant")
permit (principal, action == Action::"po.create", resource is PurchaseOrder)
when {
  principal == context.grant.delegate &&
  context.grant.actions.contains("po.create") &&
  (!(context.constraints has vendor_in) || context.constraints.vendor_in.contains(resource.vendor_id)) &&
  (!(context.constraints has max_amount_minor) || resource.total_minor <= context.constraints.max_amount_minor) &&
  (!(context.constraints has currency_in) || context.constraints.currency_in.contains(resource.currency))
};

@id("po-submit-same-task")
permit (principal, action == Action::"po.submit", resource is PurchaseOrder)
when {
  principal == context.grant.delegate &&
  context.grant.actions.contains("po.submit") &&
  resource.stamped_task_id == context.grant.task_id &&
  (!(context.constraints has vendor_in) || context.constraints.vendor_in.contains(resource.vendor_id)) &&
  (!(context.constraints has max_amount_minor) || resource.total_minor <= context.constraints.max_amount_minor) &&
  (!(context.constraints has currency_in) || context.constraints.currency_in.contains(resource.currency))
};

@id("po-cancel-same-task")
permit (principal, action == Action::"po.cancel", resource is PurchaseOrder)
when {
  principal == context.grant.delegate &&
  context.grant.actions.contains("po.cancel") &&
  resource.stamped_task_id == context.grant.task_id &&
  (!(context.constraints has vendor_in) || context.constraints.vendor_in.contains(resource.vendor_id)) &&
  (!(context.constraints has max_amount_minor) || resource.total_minor <= context.constraints.max_amount_minor) &&
  (!(context.constraints has currency_in) || context.constraints.currency_in.contains(resource.currency))
};

@id("po-read-same-task")
permit (principal, action == Action::"po.read", resource is PurchaseOrder)
when {
  principal == context.grant.delegate &&
  context.grant.actions.contains("po.read") &&
  resource.stamped_task_id == context.grant.task_id &&
  (!(context.constraints has vendor_in) || context.constraints.vendor_in.contains(resource.vendor_id)) &&
  (!(context.constraints has max_amount_minor) || resource.total_minor <= context.constraints.max_amount_minor) &&
  (!(context.constraints has currency_in) || context.constraints.currency_in.contains(resource.currency))
};
