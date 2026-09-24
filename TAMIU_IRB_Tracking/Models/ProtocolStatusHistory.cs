using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class ProtocolStatusHistory
    {
        [Key]
        public int HistoryID { get; set; }

        public int ProtocolID { get; set; }

        [Required]
        [MaxLength(50)]
        public string Status { get; set; } = string.Empty;

        public int ChangedBy { get; set; }

        public DateTime ChangedDate { get; set; }

        public string? Comments { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("ChangedBy")]
        public User? ChangedByUser { get; set; }
    }
}