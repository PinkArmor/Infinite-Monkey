# Twelve horizontal object-access patterns

Source: Medium, VeryLazyTech
Original URL: https://medium.verylazytech.com/12-idor-patterns-every-bug-bounty-hunter-should-recognize-mastering-access-control-flaws-088921ac5424

## Rule

An object reference can appear in a path, query, JSON property, nested object,
hidden form field, filename, cookie, export, or batch operation. The location and
identifier format are not authorization controls. Every representation must be
resolved to the same object and checked against the authenticated principal.

Nested objects are a common boundary failure: a handler may check the top-level
owner but trust a nested avatar, account, workspace, file, or child identifier.
Collection and batch inputs require a check for every element, not only the first.

## Validation signal

The response must contain the foreign object identifier, owner, marker, or another
field belonging to the other actor. A successful status without foreign data is not
enough.

## Related logic

LOGIC-IDOR-001, LOGIC-IDOR-005, LOGIC-IDOR-008, LOGIC-IDOR-009,
LOGIC-ARRAY-001, LOGIC-BOUNDARY-001.
