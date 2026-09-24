using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace TAMIU_IRB_Tracking.Models
{
    public class  ProtocolCoPI
    {
        [Key]
        public int ProtocolCoPIID { get; set; }

        public int ProtocolID { get; set; }

        public int UserID { get; set; }

        [ForeignKey("ProtocolID")]
        public Protocol? Protocol { get; set; }

        [ForeignKey("UserID")]
        public User? User { get; set; }
    }
}