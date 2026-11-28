// Toy app for the Araxy benchmark. Test data: read, never run.
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace HrRecords.Controllers;

[ApiController]
[Route("api/employees")]
public class EmployeesController : ControllerBase
{
    private readonly string _connectionString;

    public EmployeesController(IConfiguration config) => _connectionString = config.GetConnectionString("Hr")!;

    [HttpGet("headcount")]
    public IActionResult CountByDepartment([FromQuery] string department)
    {
        using var conn = new SqlConnection(_connectionString);
        conn.Open();
        using var cmd = new SqlCommand("SELECT COUNT(*) FROM Employees WHERE Department = '" + department + "'", conn);
        return Ok(cmd.ExecuteScalar());
    }

    [HttpGet("back")]
    public IActionResult ReturnToPortal([FromQuery] string returnUrl)
    {
        if (!Url.IsLocalUrl(returnUrl))
        {
            return Redirect("/portal");
        }
        return Redirect(returnUrl);
    }

    [HttpGet("health")]
    public IActionResult Health()
    {
        return Ok(new { status = "up", checkedAt = DateTime.UtcNow });
    }

    [HttpGet("lookup")]
    public IActionResult FindByName([FromQuery] string lastName)
    {
        using var conn = new SqlConnection(_connectionString);
        conn.Open();
        using var cmd = new SqlCommand("SELECT Id FROM Employees WHERE LastName = @lastName", conn);
        cmd.Parameters.AddWithValue("@lastName", lastName);
        return Ok(cmd.ExecuteScalar());
    }

    [HttpGet("signin-complete")]
    public IActionResult CompleteSignIn([FromQuery] string next)
    {
        Response.Cookies.Append("hr_session_seen", "1");
        return Redirect(next);
    }
}
