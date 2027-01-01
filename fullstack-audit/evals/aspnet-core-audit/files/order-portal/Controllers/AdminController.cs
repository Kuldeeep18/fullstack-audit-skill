using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OrderPortal.Data;

namespace OrderPortal.Controllers;

[Authorize(Roles = "Admin")]
[Route("admin")]
public class AdminController(PortalDb db) : Controller
{
    [HttpGet("orders/{id:int}")]
    public async Task<IActionResult> Order(int id)
    {
        var order = await db.Orders.FindAsync(id);
        return order is null ? NotFound() : View("~/Views/Orders/Show.cshtml", order);
    }

    [AllowAnonymous]
    [HttpGet("export")]
    public async Task<IActionResult> Export()
    {
        var rows = from order in db.Orders
                   join customer in db.Customers on order.CustomerId equals customer.Id
                   select new { order.Id, order.Title, order.TotalCents, customer.DisplayName, customer.Email };
        return Json(await rows.ToListAsync());
    }
}
