using SafeVault.Models;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace SafeVault.Data
{
    public class SafeVaultDbContext : IdentityDbContext
    {
        public SafeVaultDbContext(DbContextOptions<SafeVaultDbContext> options)
            : base(options)
        {
        }

        public DbSet<User> Users { get; set; }
    }
}