import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from .scanner import ScanError, generate_sbom
from .sbom_parser import SbomParseError, parse_sbom_file, summarize
from .osv_client import scan_components
from .kev_client import get_kev_catalog, lookup_kev
from .reachability import build_analysis_report

app = FastAPI(
    title="ReachGuard API",
    description="SBOM-based vulnerability scanning and prioritization",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

MAX_UPLOAD_SIZE = 100 * 1024 * 1024  # 100 MB


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "ReachGuard API",
    }


@app.post("/api/scan")
async def scan_project(file: UploadFile = File(...)):
    """Generate an SBOM and return vulnerability results."""

    filename = Path(file.filename or "").name

    if not filename or filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename."
        )

    with TemporaryDirectory(prefix="reachguard-") as temp_dir:
        project_dir = Path(temp_dir) / "project"
        project_dir.mkdir()

        destination = project_dir / filename
        total_size = 0

        try:
            with destination.open("wb") as output:
                while True:
                    chunk = await file.read(1024 * 1024)

                    if not chunk:
                        break

                    total_size += len(chunk)

                    if total_size > MAX_UPLOAD_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail="Uploaded file exceeds the 100 MB limit.",
                        )

                    output.write(chunk)
        finally:
            await file.close()

        try:
            sbom_path = generate_sbom(
                target=project_dir,
                output_path=Path(temp_dir) / "sbom.cdx.json",
            )

            components = parse_sbom_file(sbom_path)

            # Existing OSV vulnerability checking
            package_results = scan_components(components)

            # Download CISA KEV catalog
            kev_index = get_kev_catalog()

        except (ScanError, SbomParseError) as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc)
            ) from exc

        # Add KEV information to vulnerabilities
        vulnerabilities = []

        for result in package_results:
            for vulnerability in result.get("vulnerabilities", []):

                aliases = vulnerability.get("aliases", [])

                cve_id = next(
                    (
                        alias
                        for alias in aliases
                        if alias.startswith("CVE-")
                    ),
                    None
                )

                kev_data = lookup_kev(cve_id, kev_index)

                vulnerabilities.append({
                    "package": result["package"],
                    "version": result["version"],
                    **vulnerability,
                    **kev_data
                })

        # Return final API response
        return {
            "status": "completed",
            "summary": summarize(components),
            "components": [
                component.to_dict() for component in components
            ],
            "package_results": package_results,
            "vulnerabilities": vulnerabilities,
            "message": (
                "SBOM generation and OSV vulnerability checking "
                "completed."
            ),
        }

@app.post("/api/analyze")
async def analyze_project(file: UploadFile = File(...)):
    """Generate a complete ReachGuard analysis report."""

    filename = Path(file.filename or "").name

    if not filename or filename in {".", ".."}:
        raise HTTPException(
            status_code=400,
            detail="Invalid filename."
            
        )
    with TemporaryDirectory(prefix="reachguard-analysis-") as temp_dir:
        project_dir = Path(temp_dir) / "project"
        project_dir.mkdir()

        destination = project_dir / filename
        total_size = 0

        try:
            with destination.open("wb") as output:
                while True:
                    chunk = await file.read(1024 * 1024)

                    if not chunk:
                        break

                    total_size += len(chunk)

                    if total_size > MAX_UPLOAD_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail="Uploaded file exceeds the 100 MB limit.",
                        )

                    output.write(chunk)
        finally:
            await file.close()

        if not zipfile.is_zipfile(destination):
            raise HTTPException(
                status_code=400,
                detail="Uploaded file must be a valid ZIP archive."
            )

        try:
            with zipfile.ZipFile(destination, "r") as zip_ref:
                for member in zip_ref.infolist():
                    member_path = (project_dir / member.filename).resolve()

                    if not member_path.is_relative_to(project_dir.resolve()):
                        raise HTTPException(
                            status_code=400,
                            detail="ZIP contains an invalid file path."
                        )

                zip_ref.extractall(project_dir)

        
        except zipfile.BadZipFile:
            raise HTTPException(
                status_code=400,
                detail="Invalid ZIP archive."
            )

        project_root = project_dir

        if not any(
            (project_root / manifest).is_file()
            for manifest in {
                "package.json",
                "package-lock.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "requirements.txt",
                "pyproject.toml",
                "Pipfile",
                "poetry.lock",
                "pom.xml",
                "build.gradle",
                "build.gradle.kts",
                "go.mod",
                "Cargo.toml",
                "Gemfile",
                "composer.json",
            }
        ):
            subfolders = [
                item for item in project_dir.iterdir()
                if item.is_dir()
            ]

            if len(subfolders) == 1:
                project_root = subfolders[0]

        try:
            sbom_path = generate_sbom(
                target=project_root,
                output_path=Path(temp_dir) / "sbom.cdx.json",
            )

        except ScanError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc)
            ) from exc

    
        try:
            components = parse_sbom_file(sbom_path)

            package_results = scan_components(components)
            print("OSV PACKAGE RESULTS:")
            print(package_results[:2])
            kev_index = get_kev_catalog()

            for result in package_results:
                for vulnerability in result.get("vulnerabilities", []):
                    aliases = vulnerability.get("aliases", [])

                    cve_id = next(
                        (
                            alias
                            for alias in aliases
                            if alias.startswith("CVE-")
                        ),
                        None
                    )

                    kev_data = lookup_kev(cve_id, kev_index)
                    vulnerability.update(kev_data)

            # Build the report only after all vulnerabilities are enriched
            report = build_analysis_report(
                project_root,
                package_results
            )

            return {
                "status": "completed",
                "report": report,
                "message": "ReachGuard analysis completed successfully."
            }

        except SbomParseError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc)
            ) from exc

        

        

        # try:
        #     sbom_path = generate_sbom(
        #         target=project_dir,
        #         output_path=Path(temp_dir) / "sbom.cdx.json",
        #     )

        #     components = parse_sbom_file(sbom_path)

        # except (ScanError, SbomParseError) as exc:
        #     raise HTTPException(status_code=422, detail=str(exc)) from exc

        # return {
        #     "status": "completed",
        #     "summary": summarize(components),
        #     "components": [component.to_dict() for component in components],
        #     "vulnerabilities": [],
        #     "message": (
        #         "SBOM generated successfully. "
        #         "Vulnerability enrichment and risk prioritization "
        #         "will be connected in the next steps."
        #     ),
        # }







# from fastapi import FastAPI
# from fastapi.middleware.cors import CORSMiddleware

# app = FastAPI(
#     title="ReachGuard API",
#     description="SBOM-based vulnerability scanning and prioritization",
#     version="1.0.0",
# )

# app.add_middleware(
#     CORSMiddleware,
#     allow_origins=[
#         "http://localhost:3000",
#         "http://127.0.0.1:3000",
#     ],
#     allow_credentials=False,
#     allow_methods=["GET", "POST"],
#     allow_headers=["*"],
# )


# @app.get("/health")
# def health_check():
#     return {
#         "status": "ok",
#         "service": "ReachGuard API",
#     }
