using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class Protocol
    {
        [Key]
        public int ProtocolID { get; set; }

        [Required]
        [MaxLength(50)]
        public string ProtocolNumber { get; set; } = string.Empty;

        [Required]
        [MaxLength(255)]
        public string Title { get; set; } = string.Empty;

        public string? Description { get; set; }

        public int PIUserID { get; set; }

        public DateTime? SubmissionDate { get; set; }

        [Required]
        [MaxLength(50)]
        public string CurrentStatus { get; set; } = "Draft";

        public DateTime LastUpdated { get; set; }

        [ForeignKey("PIUserID")]
        public User? PI { get; set; }
    }
}