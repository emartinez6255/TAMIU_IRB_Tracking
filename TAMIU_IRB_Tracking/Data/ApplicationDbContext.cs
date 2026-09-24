using Microsoft.EntityFrameworkCore;
using TAMIU_IRB_Tracking.Models;

namespace TAMIU_IRB_Tracking.Data
{
    public class ApplicationDbContext : DbContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
            : base(options)
        {
        }

        public DbSet<User> Users { get; set; }
        public DbSet<Role> Roles { get; set; }
        public DbSet<Protocol> Protocols { get; set; }
        public DbSet<ProtocolCoPI> ProtocolCoPIs { get; set; }
        public DbSet<ReviewerAssignment> ReviewerAssignments { get; set; }
        public DbSet<Review> Reviews { get; set; }
        public DbSet<Feedback> Feedback { get; set; }
        public DbSet<ProtocolStatusHistory> ProtocolStatusHistory { get; set; }
        public DbSet<Document> Documents { get; set; }
    }
}