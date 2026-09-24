using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class Feedback
    {
        [Key]
        public int FeedbackID { get; set; }

        public int ProtocolID { get; set; }

        public int AdminID { get; set; }

        [Required]
        public string FeedbackText { get; set; } = string.Empty;

        public DateTime CreatedDate { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("AdminID")]
        public User? Admin { get; set; }
    }
}