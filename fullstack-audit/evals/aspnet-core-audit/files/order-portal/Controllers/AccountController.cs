using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using OrderPortal.Data;
using OrderPortal.Models;

namespace OrderPortal.Controllers;

[Authorize]
[Route("account")]
public class AccountController(PortalDb db, IPasswordHasher<Customer> hasher) : Controller
{
    [AllowAnonymous]
    [HttpGet("login")]
    public IActionResult Login() => View();

    [AllowAnonymous]
    [EnableRateLimiting("login")]
    [HttpPost("login")]
    public async Task<IActionResult> Login(string username, string password)
    {
        if (!ModelState.IsValid) return View();

        var customer = await db.Customers.SingleOrDefaultAsync(c => c.Username == username);
        if (customer is null ||
            hasher.VerifyHashedPassword(customer, customer.PasswordHash, password) == PasswordVerificationResult.Failed)
        {
            ModelState.AddModelError("", "Wrong username or password.");
            return View();
        }

        Claim[] claims =
        [
            new(ClaimTypes.NameIdentifier, customer.Id.ToString()),
            new(ClaimTypes.Name, customer.Username),
            new(ClaimTypes.Role, customer.Role),
        ];
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignInAsync(new ClaimsPrincipal(identity));
        return RedirectToAction("Index", "Orders");
    }

    [IgnoreAntiforgeryToken]
    [HttpPost("email")]
    public async Task<IActionResult> ChangeEmail([EmailAddress] string email)
    {
        if (!ModelState.IsValid) return BadRequest(ModelState);

        var customer = await db.Customers.FindAsync(User.CustomerId());
        customer!.Email = email;
        await db.SaveChangesAsync();
        return NoContent();
    }

    [HttpPost("name")]
    public async Task<IActionResult> ChangeName([StringLength(80)] string displayName)
    {
        if (!ModelState.IsValid) return BadRequest(ModelState);

        var customer = await db.Customers.FindAsync(User.CustomerId());
        customer!.DisplayName = displayName;
        await db.SaveChangesAsync();
        return NoContent();
    }
}
