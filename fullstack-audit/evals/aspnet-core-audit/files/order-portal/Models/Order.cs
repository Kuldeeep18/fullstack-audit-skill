namespace OrderPortal.Models;

public class Order
{
    public int Id { get; set; }
    public int CustomerId { get; set; }
    public string Title { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Status { get; set; } = "pending";
    public int TotalCents { get; set; }
}

public record UpdateNotesRequest(string Notes);
