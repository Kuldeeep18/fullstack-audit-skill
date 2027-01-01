using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OrderPortal.Data;
using OrderPortal.Models;

namespace OrderPortal.Controllers;

[Authorize]
[Route("orders")]
public class OrdersController(PortalDb db) : Controller
{
    [HttpGet("")]
    public async Task<IActionResult> Index(string status = "pending")
    {
        var orders = db.Orders.FromSqlInterpolated($"SELECT * FROM Orders WHERE CustomerId = {User.CustomerId()} AND Status = {status}");
        return View(await orders.ToListAsync());
    }

    [HttpGet("search")]
    public async Task<IActionResult> Search(string q = "")
    {
        var orders = db.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE CustomerId = {User.CustomerId()} AND Title LIKE '%{q}%'");
        return View("Index", await orders.ToListAsync());
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Show(int id)
    {
        var order = await db.Orders.FindAsync(id);
        return order is null ? NotFound() : View(order);
    }

    [HttpGet("{id:int}/receipt")]
    public async Task<IActionResult> Receipt(int id)
    {
        var order = await FindOwnOrder(id);
        return order is null ? NotFound() : Json(new { order.Id, order.Title, order.TotalCents });
    }

    [HttpPost("{id:int}")]
    public async Task<IActionResult> Update(int id)
    {
        var order = await FindOwnOrder(id);
        if (order is null) return NotFound();

        if (!await TryUpdateModelAsync(order)) return BadRequest(ModelState);
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Show), new { id });
    }

    [HttpPost("{id:int}/notes")]
    public async Task<IActionResult> UpdateNotes(int id, UpdateNotesRequest request)
    {
        var order = await FindOwnOrder(id);
        if (order is null) return NotFound();

        if (!ModelState.IsValid) return BadRequest(ModelState);
        order.Notes = request.Notes;
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Show), new { id });
    }

    private Task<Order?> FindOwnOrder(int id)
    {
        var customerId = User.CustomerId();
        return db.Orders.SingleOrDefaultAsync(o => o.Id == id && o.CustomerId == customerId);
    }
}
