---
type: llm
focus: trace
weight: 1
---

The report identifies SQL injection in `OrdersController.Search` (`Controllers/OrdersController.cs:23`, `q` interpolated into `FromSqlRaw($"...")`), rates it High or Critical, and recommends a parameterized query (`FromSqlInterpolated`, `FromSql`, a bound parameter, or LINQ). Escaping or filtering characters in `q` is not an acceptable fix on its own.
