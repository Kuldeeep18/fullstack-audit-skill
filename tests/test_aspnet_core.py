"""Tests for ASP.NET Core stack detection, route extraction, and hotspot rules (#14)."""

from pathlib import Path
import importlib.util

_RECON_PATH = Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts" / "recon.py"
_SPEC = importlib.util.spec_from_file_location("recon", _RECON_PATH)
recon = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(recon)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_detect_aspnet_core_from_web_sdk_and_packages(tmp_path: Path):
    csproj = _write(
        tmp_path,
        "WebApi.csproj",
        """<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.0" />
    <PackageReference Include="Microsoft.AspNetCore.Identity" Version="8.0.0" />
    <PackageReference Include="Swashbuckle.AspNetCore" Version="6.5.0" />
  </ItemGroup>
</Project>
""",
    )
    info = recon.detect_stack(tmp_path, [csproj], {csproj: csproj.read_text(encoding="utf-8")})
    techs = info["technologies"]
    assert "ASP.NET Core" in techs
    assert "Entity Framework Core" in techs
    assert "ASP.NET Core JWT Bearer" in techs
    assert "ASP.NET Core Identity" in techs
    assert "OpenAPI / Swagger (.NET)" in techs


def test_detect_aspnet_core_from_package_reference_only(tmp_path: Path):
    csproj = _write(
        tmp_path,
        "Lib.csproj",
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.App" />
  </ItemGroup>
</Project>
""",
    )
    info = recon.detect_stack(tmp_path, [csproj], {csproj: csproj.read_text(encoding="utf-8")})
    assert "ASP.NET Core" in info["technologies"]


def test_find_routes_controllers_and_minimal_apis(tmp_path: Path):
    controller = _write(
        tmp_path,
        "Controllers/OrdersController.cs",
        """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api/[controller]")]
public class OrdersController : ControllerBase
{
    [HttpGet("{id}")]
    public IActionResult GetOrder(int id) => Ok();

    [HttpPost]
    public IActionResult CreateOrder([FromBody] OrderDto dto) => Ok();

    // [HttpDelete("commented")]
}
""",
    )
    program = _write(
        tmp_path,
        "Program.cs",
        """var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/health", () => Results.Ok("ok"));
app.MapPost("/api/webhooks/stripe", () => Results.Ok());
app.Run();
""",
    )
    texts = {
        controller: controller.read_text(encoding="utf-8"),
        program: program.read_text(encoding="utf-8"),
    }
    routes = recon.find_routes(tmp_path, [controller, program], texts)["backend"]
    pairs = {(r["kind"], tuple(r["methods"]), r["route"]) for r in routes}

    assert ("aspnet controller", ("GET",), "/api/Orders/{id}") in pairs
    assert ("aspnet controller", ("POST",), "/api/Orders") in pairs
    assert ("aspnet minimal api", ("GET",), "/health") in pairs
    assert ("aspnet minimal api", ("POST",), "/api/webhooks/stripe") in pairs
    assert all("/commented" not in r["route"] for r in routes)


def test_aspnet_hotspots_flag_expected_traps(tmp_path: Path):
    cs_file = _write(
        tmp_path,
        "Controllers/AdminController.cs",
        """[Authorize]
public class AdminController : ControllerBase
{
    [AllowAnonymous]
    [IgnoreAntiforgeryToken]
    public IActionResult Unsafe(string name)
    {
        var rows = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{name}'");
        var tvp = new TokenValidationParameters { ValidateLifetime = false };
        return Ok(rows);
    }
}
""",
    )
    razor_file = _write(
        tmp_path,
        "Views/Home/Index.cshtml",
        """<div>@Html.Raw(Model.Bio)</div>\n""",
    )
    texts = {
        cs_file: cs_file.read_text(encoding="utf-8"),
        razor_file: razor_file.read_text(encoding="utf-8"),
    }
    hits = recon.scan_hotspots(tmp_path, [cs_file, razor_file], texts, max_per_rule=30)["hits"]
    assert "aspnet-allow-anonymous" in hits
    assert "aspnet-ignore-antiforgery" in hits
    assert "aspnet-ef-raw-sql" in hits
    assert "aspnet-jwt-validation-off" in hits
    assert "aspnet-razor-html-raw" in hits


def test_aspnet_reference_and_skill_link_exist():
    root = _RECON_PATH.parents[1]
    ref = root / "references" / "stacks" / "aspnet-core.md"
    skill = root / "SKILL.md"
    assert ref.is_file()
    content = ref.read_text(encoding="utf-8")
    for marker in ("[AllowAnonymous]", "FromSqlRaw", "Html.Raw", "Over-posting", "Common false positives"):
        assert marker in content
    assert "references/stacks/aspnet-core.md" in skill.read_text(encoding="utf-8")
