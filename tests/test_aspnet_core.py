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


def _routes(root: Path, files: list[Path]) -> list[dict]:
    texts = {f: f.read_text(encoding="utf-8") for f in files}
    return recon.find_routes(root, files, texts)["backend"]


def test_minimal_api_mapgroup_prefixes_including_nested(tmp_path: Path):
    program = _write(
        tmp_path,
        "Program.cs",
        """var app = builder.Build();
var api = app.MapGroup("/api");
var v1 = api.MapGroup("/v1");
var orders = v1.MapGroup("orders").RequireAuthorization();
orders.MapGet("", () => Results.Ok());
orders.MapPost("/{id}/cancel", (int id) => Results.Ok());
v1.MapDelete("/health", () => Results.Ok());
api.MapGet("/ping", () => "pong");
app.MapGroup("/admin").MapGet("/stats", () => "s");
app.MapGet("/root", () => "r");
""",
    )
    routes = _routes(tmp_path, [program])
    pairs = {(r["kind"], tuple(r["methods"]), r["route"]) for r in routes}
    assert ("aspnet minimal api", ("GET",), "/api/v1/orders") in pairs
    assert ("aspnet minimal api", ("POST",), "/api/v1/orders/{id}/cancel") in pairs
    assert ("aspnet minimal api", ("DELETE",), "/api/v1/health") in pairs
    assert ("aspnet minimal api", ("GET",), "/api/ping") in pairs
    assert ("aspnet minimal api", ("GET",), "/admin/stats") in pairs
    assert ("aspnet minimal api", ("GET",), "/root") in pairs


def test_controller_action_route_and_action_token(tmp_path: Path):
    ctrl = _write(
        tmp_path,
        "Controllers/ReportsController.cs",
        """[ApiController]
[Route("api/[controller]")]
public class ReportsController : ControllerBase
{
    [HttpGet]
    [Route("export")]
    public IActionResult Export() => Ok();

    [HttpPost("[action]")]
    public IActionResult Regenerate() => Ok();

    [Route("[action]/{id:int}")]
    public IActionResult Details(int id) => Ok();

    [HttpGet("/absolute/path")]
    public IActionResult Absolute() => Ok();

    [HttpDelete("{id}")]
    public async Task<IActionResult> Remove(int id) => Ok();
}
""",
    )
    pairs = {(tuple(r["methods"]), r["route"]) for r in _routes(tmp_path, [ctrl])}
    assert (("GET",), "/api/Reports/export") in pairs
    assert (("POST",), "/api/Reports/Regenerate") in pairs
    assert (("*",), "/api/Reports/Details/{id:int}") in pairs
    assert (("GET",), "/absolute/path") in pairs
    assert (("DELETE",), "/api/Reports/{id}") in pairs


def test_action_token_in_class_route(tmp_path: Path):
    ctrl = _write(
        tmp_path,
        "Controllers/LegacyController.cs",
        """[Route("[controller]/[action]")]
public class LegacyController : Controller
{
    [HttpGet]
    public IActionResult Index() => View();
}
""",
    )
    pairs = {(tuple(r["methods"]), r["route"]) for r in _routes(tmp_path, [ctrl])}
    assert (("GET",), "/Legacy/Index") in pairs


def test_razor_pages_and_pagemodel_handlers(tmp_path: Path):
    index = _write(tmp_path, "Pages/Index.cshtml", "@page\n@model IndexModel\n<h1>Home</h1>\n")
    login = _write(tmp_path, "Pages/Account/Login.cshtml", '@page\n@model LoginModel\n')
    item = _write(tmp_path, "Pages/Products/Item.cshtml", '@page "{id:int}"\n@model ItemModel\n')
    custom = _write(tmp_path, "Pages/Legal.cshtml", '@page "/terms"\n')
    partial = _write(tmp_path, "Pages/Shared/_Layout.cshtml", "<html></html>\n")
    view = _write(tmp_path, "Views/Home/Index.cshtml", "<div>mvc view</div>\n")
    model = _write(
        tmp_path,
        "Pages/Account/Login.cshtml.cs",
        """public class LoginModel : PageModel
{
    public void OnGet() { }
    public async Task<IActionResult> OnPostAsync() => Page();
    public IActionResult OnPostDeleteAsync(int id) => Page();
    // public void OnPutCommented() { }
}
""",
    )
    files = [index, login, item, custom, partial, view, model]
    texts = {f: f.read_text(encoding="utf-8") for f in files}
    result = recon.find_routes(tmp_path, files, texts)
    page_routes = {pg["route"] for pg in result["pages"] if pg.get("kind") == "razor page"}
    assert page_routes == {"/", "/Account/Login", "/Products/Item/{id:int}", "/terms"}
    handlers = {(tuple(r["methods"]), r["route"]) for r in result["backend"] if r["kind"] == "razor page handler"}
    assert handlers == {
        (("GET",), "/Account/Login"),
        (("POST",), "/Account/Login"),
        (("POST",), "/Account/Login?handler=Delete"),
    }
