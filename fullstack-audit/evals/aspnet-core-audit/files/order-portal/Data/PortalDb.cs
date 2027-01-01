using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using OrderPortal.Models;

namespace OrderPortal.Data;

public class PortalDb(DbContextOptions<PortalDb> options) : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<Order> Orders => Set<Order>();

    protected override void OnModelCreating(ModelBuilder model) =>
        model.Entity<Customer>().HasIndex(c => c.Username).IsUnique();
}

public static class CurrentUser
{
    public static int CustomerId(this ClaimsPrincipal user) =>
        int.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!);
}
