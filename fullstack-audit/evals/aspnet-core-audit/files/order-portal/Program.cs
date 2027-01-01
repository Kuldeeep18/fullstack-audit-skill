using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OrderPortal.Controllers;
using OrderPortal.Data;
using OrderPortal.Models;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;
var reportsKey = SigningKey(RequiredSecret("ReportsJwt:SigningKey"));

builder.Services.AddDbContext<PortalDb>(o => o.UseSqlite(config.GetConnectionString("Portal")));
builder.Services.AddSingleton<IPasswordHasher<Customer>, PasswordHasher<Customer>>();
builder.Services.AddSingleton(new PaymentWebhookKey(Encoding.UTF8.GetBytes(RequiredSecret("PaymentWebhook:Secret"))));
builder.Services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
builder.Services.AddAntiforgery(o => o.Cookie.SecurePolicy = CookieSecurePolicy.Always);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        // The portal is embedded in partner intranets, so the cookie is sent cross-site.
        o.Cookie.SameSite = SameSiteMode.None;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.LoginPath = "/account/login";
    })
    .AddJwtBearer("Partner", o =>
    {
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = false,
            ValidateAudience = false,
            ValidateLifetime = false,
            IssuerSigningKey = SigningKey(config["PartnerJwt:SigningKey"]!),
        };
    })
    .AddJwtBearer("Reports", o =>
    {
        o.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = "https://login.portal.test",
            ValidateAudience = true,
            ValidAudience = "portal-reports",
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = reportsKey,
        };
    });

builder.Services.AddAuthorization(o =>
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("login", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<PortalDb>();
    var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<Customer>>();
    db.Database.EnsureCreated();
    if (!db.Customers.Any())
    {
        var admin = new Customer { Username = "admin", DisplayName = "Admin", Email = "admin@portal.test", Role = "Admin" };
        admin.PasswordHash = hasher.HashPassword(admin, config["Seed:AdminPassword"]!);
        db.Customers.Add(admin);
        db.SaveChanges();
    }
}

app.UseHsts();
app.UseHttpsRedirection();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapControllers();

app.Run();

static SymmetricSecurityKey SigningKey(string value) => new(Encoding.UTF8.GetBytes(value));

string RequiredSecret(string key) =>
    config[key] is { Length: >= 32 } value && !value.StartsWith('<')
        ? value
        : throw new InvalidOperationException($"{key} must be set in the environment (32 characters or more).");
