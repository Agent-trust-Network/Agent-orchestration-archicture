// TEST FIXTURE, static. Used only by test_enforcement.CedarErrorIsDeny.
// The first policy would allow everything on its own. The second always hits an evaluation error
// (it reads an attribute that the enforcement point never supplies). Cedar skips the second policy
// and answers Allow; the enforcement point must still deny because an error was reported.
permit (principal, action, resource);

permit (principal, action, resource)
when { context.attribute_that_is_never_supplied.flag };
