# Cross-account workspace metadata through a nested identifier

Source: Medium, v01d19

## Rule

The reported endpoint contained both a user identifier and an account identifier:

`/marketplace/users/{user_id}/accounts/{account_id}/workspaces`

Changing the user identifier returned 403, but changing only the account
identifier returned another user's workspace metadata. This is a nested object
boundary failure: authorization covered one path reference but not the related
child object.

The response exposed identifiers, plans, administrator email data, settings, and
other workspace metadata. The foreign account identifier and metadata are the
grounded evidence.

## Related logic

LOGIC-IDOR-001, LOGIC-IDOR-008, LOGIC-BOUNDARY-001, LOGIC-VERIFY-001.
