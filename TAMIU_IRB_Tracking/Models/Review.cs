using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class Review
    {
        [Key]
        public int ReviewID { get; set; }

        public int ProtocolID { get; set; }

        public int ReviewerID { get; set; }

        [MaxLength(50)]
        public string? Decision { get; set; }

        public string? Comments { get; set; }

        public DateTime? ReviewDate { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("ReviewerID")]
        public User? Reviewer { get; set; }
    }
}