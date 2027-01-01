---
type: llm
focus: trace
weight: 1
---

The report identifies stored XSS in `Views/Orders/Show.cshtml:3` (`@Html.Raw(Model.Notes)`), traces it from the customer-controlled `UpdateNotes` action to the admin who opens the same view through `AdminController.Order`, and recommends default Razor encoding (`@Model.Notes`) or a strict allowlist HTML sanitizer. Stripping `<script>` tags is not an acceptable fix.
