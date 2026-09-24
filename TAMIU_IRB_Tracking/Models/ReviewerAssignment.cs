using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class ReviewerAssignment
    {
        [Key]
        public int AssignmentID { get; set; }

        public int ProtocolID { get; set; }

        public int ReviewerID { get; set; }

        public DateTime AssignedDate { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("ReviewerID")]
        public User? Reviewer { get; set; }
    }
}