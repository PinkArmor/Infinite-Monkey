---
logic_id: LOGIC-COLLECTION-001
category: form_collection_truthiness
source_url: synthetic://authentication/raw/other/ruby/form-array-truthiness
---

A form field expected to contain one scalar may be supplied with bracket syntax that the parser turns into a collection. Scalar normalization can correctly treat remember_me=false as false. A request field written remember_me[]: collection containing "false" skips that branch and is truthy in the language runtime, producing status 200 and a response with remember: string "persistent". Scalar contracts must reject arrays, repeated values, and object-shaped inputs before applying truthiness.
