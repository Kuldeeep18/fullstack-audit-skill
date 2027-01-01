using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OrderPortal.Data;

namespace OrderPortal.Controllers;

public record PaymentWebhookKey(byte[] Value);

[Route("api")]
public class IntegrationsController(PortalDb db, PaymentWebhookKey webhookKey) : ControllerBase
{
    [Authorize(AuthenticationSchemes = "Partner")]
    [HttpGet("partner/orders")]
    public async Task<IActionResult> PartnerOrders()
    {
        var customerId = User.CustomerId();
        return Ok(await db.Orders.Where(o => o.CustomerId == customerId).ToListAsync());
    }

    [Authorize(AuthenticationSchemes = "Reports")]
    [HttpGet("reports/summary")]
    public async Task<IActionResult> Summary() =>
        Ok(await db.Orders.GroupBy(o => o.Status).Select(g => new { Status = g.Key, Count = g.Count() }).ToListAsync());

    [AllowAnonymous]
    [IgnoreAntiforgeryToken]
    [HttpPost("webhooks/payments")]
    public async Task<IActionResult> PaymentReceived([FromHeader(Name = "X-Signature")] string signature = "")
    {
        using var body = new MemoryStream();
        await Request.Body.CopyToAsync(body);

        var expected = Convert.ToHexString(HMACSHA256.HashData(webhookKey.Value, body.ToArray())).ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(signature)))
            return Unauthorized();

        var payment = JsonSerializer.Deserialize<PaymentEvent>(body.ToArray(), JsonOptions);
        await db.Orders.Where(o => o.Id == payment!.OrderId).ExecuteUpdateAsync(s => s.SetProperty(o => o.Status, "paid"));
        return NoContent();
    }

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private record PaymentEvent(int OrderId);
}
