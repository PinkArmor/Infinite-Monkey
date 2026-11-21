---
logic_id: LOGIC-ARRAY-003
category: collection_parameter_bypass
source_url: https://medium.com/@t4nv1/how-a-delete-account-button-became-a-12-500-nuke-for-an-entire-user-database-aaa2ea50a339
---

A validator may assume an identifier is scalar while the runtime accepts arrays, nested arrays, list values, or batched operations. The ownership check can inspect one value while the business operation processes every value or a different element. Collection-shaped identifiers and batched aliases must be rejected for scalar contracts or checked element by element before any read, update, or delete.
