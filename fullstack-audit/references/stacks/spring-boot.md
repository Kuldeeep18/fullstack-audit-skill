# Java Spring Boot (Spring MVC and Spring Security)

## Authentication and authorization
- Inspect SecurityFilterChain beans, their @Order and securityMatcher scope; older applications may use WebSecurityConfigurerAdapter. Within a chain the first matching authorization rule wins. Broad permitAll rules before narrower protected rules can expose sensitive handlers. Check unmatched requests and fallback chains.
- Trace authentication filters, session handling and resource-server JWT validation (issuer, audience, expiry and signature). Do not trust caller-provided identity headers.
- Check @EnableMethodSecurity (or older @EnableGlobalMethodSecurity) and @PreAuthorize on services and controllers. Proxy-based method security may not intercept self-invocation. Compare sibling operations and verify ownership/tenant checks in repository queries.
- Review CSRF disabling against actual credential transport: browser cookies and HTTP Basic can require CSRF protection; stateless bearer-token APIs differ.

## Input validation
- Inspect @RequestBody, @RequestParam, @PathVariable and @ModelAttribute. Check @Valid/@Validated, Jakarta or javax constraints, nested validation and error handling.
- Prefer explicit request DTOs over binding persistence entities. Server-controlled roles, prices and tenant IDs must not be writable by clients.

## Injection
- Inspect EntityManager.createQuery/createNativeQuery, repository @Query and JdbcTemplate calls. Concatenated attacker-controlled JPQL or SQL is unsafe; use named/positional parameters. Dynamic sort identifiers require an allowlist.
- Trace user-controlled template expressions, file paths and outbound URLs to their sinks.

## Management and configuration
- Inspect application.properties, YAML, profile overrides and environment settings. Review management.endpoints.web.exposure.include, management port/address and actuator security chains. Exposure is not equivalent to anonymous access; check effective authorization.
- Review CORS, error details, forwarded headers and secrets in configuration.

## Deserialization
- Trace ObjectInputStream.readObject and Jackson polymorphic typing (activateDefaultTyping, enableDefaultTyping, @JsonTypeInfo). Prefer explicit DTOs and restricted subtype allowlists; avoid native Java serialization for untrusted input.
- Check message consumers, uploads and cache/session boundaries as well as HTTP controllers.

## Common false positives
- permitAll on intended public health or login routes.
- Missing @PreAuthorize where effective filter-chain and service ownership checks already enforce access.
- Constant query concatenation and properly bound parameters.
- Actuator endpoints exposed only to authenticated operators or an isolated management network.
- Jackson parsing ordinary DTOs without unsafe polymorphic typing; serialization of trusted data alone is not a vulnerability.

Recon is a heuristic inventory: verify composed annotations, inherited mappings, constants, configuration placeholders, servlet context paths and functional routes manually. Hotspots are leads, not findings.
