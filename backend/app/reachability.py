
"""Reachability analysis for ReachGuard."""

from pathlib import Path


# JavaScript and TypeScript file types
SOURCE_EXTENSIONS = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx"
}

# Folders that should not be inspected
IGNORED_FOLDERS = {
    "node_modules",
    ".git",
    "dist",
    "build",
    "coverage",
    ".next",
    ".venv",
    "venv"
}


def find_source_files(project_path: Path) -> list:
    """Find application source files."""

    source_files = []

    for file_path in project_path.rglob("*"):

        if not file_path.is_file():
            continue

        if any(
            folder in IGNORED_FOLDERS
            for folder in file_path.parts
        ):
            continue

        if file_path.suffix.lower() in SOURCE_EXTENSIONS:
            source_files.append(file_path)

    return source_files


def find_imported_dependencies(source_files: list) -> list:
    """Find package names imported by application source files."""

    import re

    imported_packages = set()

    patterns = [
        r"""require\(\s*['"]([^./][^'"]*)['"]\s*\)""",
        r"""from\s+['"]([^./][^'"]*)['"]""",
        r"""import\s+['"]([^./][^'"]*)['"]"""
    ]

    for file_path in source_files:

        try:
            content = file_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        for pattern in patterns:
            matches = re.findall(pattern, content)

            for package in matches:
                # Handle scoped packages such as @scope/package
                parts = package.split("/")

                if package.startswith("@") and len(parts) >= 2:
                    package_name = "/".join(parts[:2])
                else:
                    package_name = parts[0]

                imported_packages.add(package_name)

    return sorted(imported_packages)


import json


def find_declared_dependencies(project_path: Path) -> list:
    """Read dependencies from package.json."""

    package_file = project_path / "package.json"

    if not package_file.exists():
        return []

    try:
        package_data = json.loads(
            package_file.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError):
        return []

    dependencies = {}

    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies"
    ]:
        dependencies.update(
            package_data.get(section, {})
        )

    return list(dependencies.keys())


def compare_dependencies(
    imported_packages: list,
    declared_dependencies: list
) -> dict:
    """Compare imported packages with declared dependencies."""

    imported_set = set(imported_packages)
    declared_set = set(declared_dependencies)

    return {
        "used_dependencies": sorted(
            imported_set.intersection(declared_set)
        ),
        "unused_dependencies": sorted(
            declared_set - imported_set
        ),
        "undeclared_imports": sorted(
            imported_set - declared_set
        )
    }


def find_installed_package(
    project_path: Path,
    package_name: str
) -> Path | None:
    """Find an installed package inside node_modules."""

    package_path = (
        project_path / "node_modules" / package_name
    ).resolve()

    node_modules_path = (
        project_path / "node_modules"
    ).resolve()

    # Make sure the package path stays inside node_modules
    if not package_path.is_relative_to(node_modules_path):
        return None

    if package_path.is_dir():
        return package_path

    return None


def get_installed_package_info(
    project_path: Path,
    package_name: str
) -> dict | None:
    """Read information from an installed package's package.json."""

    package_path = find_installed_package(
        project_path,
        package_name
    )

    if package_path is None:
        return None

    package_file = package_path / "package.json"

    if not package_file.is_file():
        return None

    try:
        package_data = json.loads(
            package_file.read_text(encoding="utf-8")
        )
    except (json.JSONDecodeError, OSError):
        return None

    return {
        "name": package_data.get("name"),
        "version": package_data.get("version"),
        "main": package_data.get("main"),
        "module": package_data.get("module"),
        "dependencies": package_data.get("dependencies", {})
    }


def find_package_source_files(package_path: Path) -> list:
    """Find source files inside an installed dependency."""

    package_files = []

    ignored_folders = {
        "node_modules",
        ".git"
    }

    for file_path in package_path.rglob("*"):

        if not file_path.is_file():
            continue

        relative_parts = file_path.relative_to(
            package_path
        ).parts

        if any(
            folder in ignored_folders
            for folder in relative_parts
        ):
            continue

        if file_path.suffix.lower() in SOURCE_EXTENSIONS:
            package_files.append(file_path)

    return package_files



def find_function_definitions(source_files: list) -> list:
    """Find function definitions using Esprima's syntax tree."""

    functions = []

    def inspect_node(node, file_path):

        if isinstance(node, dict):

            node_type = node.get("type")
            function_name = None

            # Normal function declarations
            if node_type == "FunctionDeclaration":
                function_id = node.get("id")

                if function_id:
                    function_name = function_id.get("name")

            # Class methods
            elif node_type == "MethodDefinition":
                key = node.get("key")

                if key:
                    function_name = key.get("name")

            # Functions assigned to variables
            elif node_type == "VariableDeclarator":
                init = node.get("init")
                variable_id = node.get("id")

                if (
                    init
                    and init.get("type") in {
                        "FunctionExpression",
                        "ArrowFunctionExpression"
                    }
                    and variable_id
                ):
                    function_name = variable_id.get("name")

            if function_name:
                functions.append({
                    "function": function_name,
                    "file": str(file_path)
                })

            for value in node.values():
                if isinstance(value, (dict, list)):
                    inspect_node(value, file_path)

        elif isinstance(node, list):
            for item in node:
                inspect_node(item, file_path)

    for file_path in source_files:

        try:
            tree = parse_javascript_file(file_path)
            ast = tree.toDict()
            inspect_node(ast, file_path)

        except (OSError, UnicodeDecodeError, esprima.Error):
            continue

    return functions



def find_function_calls(source_files: list) -> list:
    """Find function calls using Esprima's syntax tree."""

    calls = []

    def inspect_node(node, file_path):

        if isinstance(node, dict):

            if node.get("type") == "CallExpression":

                callee = node.get("callee")
                function_name = None

                if callee:

                    # Example: getUser()
                    if callee.get("type") == "Identifier":
                        function_name = callee.get("name")

                    # Example: axios.get()
                    elif callee.get("type") == "MemberExpression":
                        property_node = callee.get("property")

                        if property_node:
                            function_name = property_node.get("name")

                if function_name:
                    calls.append({
                        "function": function_name,
                        "file": str(file_path)
                    })

            for value in node.values():
                if isinstance(value, (dict, list)):
                    inspect_node(value, file_path)

        elif isinstance(node, list):
            for item in node:
                inspect_node(item, file_path)

    for file_path in source_files:

        try:
            tree = parse_javascript_file(file_path)
            ast = tree.toDict()
            inspect_node(ast, file_path)

        except (OSError, UnicodeDecodeError, esprima.Error):
            continue

    return calls



import esprima


def parse_javascript_file(file_path: Path):
    """Parse a JavaScript file using Esprima."""

    source_code = file_path.read_text(encoding="utf-8")

    tree = esprima.parseScript(source_code)

    return tree


def build_call_graph(source_files: list) -> dict:
    """Build a basic function call graph."""

    call_graph = {}

    for file_path in source_files:

        try:
            tree = parse_javascript_file(file_path)
            ast = tree.toDict()

        except (OSError, UnicodeDecodeError, esprima.Error):
            continue

        def inspect_node(node, current_function=None):

            if isinstance(node, dict):

                node_type = node.get("type")

                # Identify the function currently being inspected
                if node_type in {
                    "FunctionDeclaration",
                    "FunctionExpression",
                    "ArrowFunctionExpression"
                }:
                    function_id = node.get("id")

                    if function_id:
                        current_function = function_id.get("name")

                    elif node_type == "ArrowFunctionExpression":
                        current_function = current_function or "anonymous"

                # Identify function calls
                if node_type == "CallExpression":

                    callee = node.get("callee")
                    called_function = None

                    if callee:
                        if callee.get("type") == "Identifier":
                            called_function = callee.get("name")

                        elif callee.get("type") == "MemberExpression":
                            property_node = callee.get("property")

                            if property_node:
                                called_function = property_node.get("name")

                    if current_function and called_function:
                        call_graph.setdefault(
                            current_function, set()
                        ).add(called_function)

                for value in node.values():
                    if isinstance(value, (dict, list)):
                        inspect_node(value, current_function)

            elif isinstance(node, list):
                for item in node:
                    inspect_node(item, current_function)

        inspect_node(ast)

    return {
        function: sorted(calls)
        for function, calls in call_graph.items()
    }


def analyze_dependency_usage(
    project_path: Path,
    package_name: str
) -> dict:
    """Analyze whether an application directly imports a dependency."""

    source_files = find_source_files(project_path)

    imported_packages = find_imported_dependencies(source_files)

    declared_dependencies = find_declared_dependencies(project_path)

    package_info = get_installed_package_info(
        project_path,
        package_name
    )

    if package_info is None:
        return {
            "package": package_name,
            "usage_status": "UNKNOWN",
            "reason": "Installed package information is unavailable."
        }

    if package_name not in declared_dependencies:
        return {
            "package": package_name,
            "usage_status": "UNKNOWN",
            "reason": "Package is not a direct declared dependency."
        }

    if package_name in imported_packages:
        return {
            "package": package_name,
            "version": package_info.get("version"),
            "usage_status": "DIRECTLY_USED",
            "reason": "Package import was found in application source code."
        }

    return {
        "package": package_name,
        "version": package_info.get("version"),
        "usage_status": "NOT_DIRECTLY_OBSERVED",
        "reason": "No direct import was detected."
    }


def analyze_all_dependency_usage(project_path: Path) -> list:
    """Analyze usage of every declared dependency."""

    declared_dependencies = find_declared_dependencies(project_path)

    results = []

    for package_name in declared_dependencies:
        result = analyze_dependency_usage(
            project_path,
            package_name
        )

        results.append(result)

    return results


def summarize_dependency_usage(dependency_usage: list) -> dict:
    """Count dependency usage classifications."""

    directly_used = 0
    not_directly_observed = 0
    unknown = 0

    for dependency in dependency_usage:
        status = dependency["usage_status"]

        if status == "DIRECTLY_USED":
            directly_used += 1
        elif status == "NOT_DIRECTLY_OBSERVED":
            not_directly_observed += 1
        else:
            unknown += 1

    return {
        "total_dependencies": len(dependency_usage),
        "directly_used": directly_used,
        "not_directly_observed": not_directly_observed,
        "unknown": unknown
    }


def calculate_risk_score(
    cvss_score: float | None,
    epss_score: float | None,
    is_kev: bool | None
) -> dict:
    """Calculate ReachGuard's vulnerability risk score."""

    if cvss_score is None or epss_score is None or is_kev is None:
        return {
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "reason": "Required risk information is missing."
        }

    risk_score = (
        (cvss_score * 0.5)
        + (epss_score * 10 * 0.3)
        + ((10 if is_kev else 0) * 0.2)
    )

    risk_score = round(risk_score, 2)

    if risk_score >= 8:
        risk_level = "CRITICAL"
    elif risk_score >= 6:
        risk_level = "HIGH"
    elif risk_score >= 3:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    

    return {
        "risk_score": risk_score,
         "risk_level": risk_level

    }


def prioritize_vulnerabilities(vulnerabilities: list) -> list:
    """Sort vulnerabilities from highest to lowest risk."""

    prioritized = []

    for vulnerability in vulnerabilities:
        result = calculate_risk_score(
            vulnerability.get("cvss_score"),
            vulnerability.get("epss_score"),
            vulnerability.get("is_kev")
        )

        prioritized.append({
            **vulnerability,
            **result
        })

    prioritized.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"] if item["risk_score"] is not None else -1
        ),
        reverse=True
    )

    return prioritized


def prioritize_package_vulnerabilities(package_results: list) -> list:
    """Prioritize vulnerabilities from existing package scan results."""

    all_vulnerabilities = []

    for package_result in package_results:
        vulnerabilities = package_result.get("vulnerabilities", [])

        for vulnerability in vulnerabilities:
            vulnerability_record = vulnerability.copy()

            vulnerability_record["package_name"] = (
                package_result.get("package", {}).get("name")
            )

            all_vulnerabilities.append(vulnerability_record)

    return prioritize_vulnerabilities(all_vulnerabilities)


def analyze_vulnerability_reachability(
    package_results: list,
    dependency_usage: list
) -> list:
    """Attach package usage evidence to vulnerability records."""

    usage_lookup = {
        item["package"]: item["usage_status"]
        for item in dependency_usage
    }

    results = []

    for package_result in package_results:
        package_name = package_result.get("package")

        for vulnerability in package_result.get("vulnerabilities", []):
            record = vulnerability.copy()

            record["package_name"] = package_name
            record["package_usage_status"] = usage_lookup.get(
                package_name, "UNKNOWN"
            )

            record["vulnerability_reachability"] = "UNKNOWN"

            results.append(record)

    return results


def build_vulnerability_report(
    package_results: list,
    dependency_usage: list
) -> list:
    """Combine risk prioritization and reachability evidence."""

    reachability_results = analyze_vulnerability_reachability(
        package_results,
        dependency_usage
    )

    prioritized_results = prioritize_vulnerabilities(
        reachability_results
    )

    return prioritized_results


def summarize_risk_levels(vulnerabilities: list) -> dict:
    """Count vulnerabilities by risk level."""

    summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0
    }

    for vulnerability in vulnerabilities:
        risk_level = vulnerability.get(
            "risk_level", "UNKNOWN"
        ).lower()

        if risk_level in summary:
            summary[risk_level] += 1

    return summary


def summarize_reachability(vulnerabilities: list) -> dict:
    """Count vulnerabilities by reachability status."""

    summary = {
        "reachable": 0,
        "unreachable": 0,
        "unknown": 0
    }

    for vulnerability in vulnerabilities:
        status = vulnerability.get(
            "vulnerability_reachability", "UNKNOWN"
        ).lower()

        if status in summary:
            summary[status] += 1

    return summary


def build_analysis_report(
    project_path: Path,
    package_results: list
) -> dict:
    """Build the final ReachGuard analysis report."""

    dependency_usage = analyze_all_dependency_usage(project_path)

    dependency_summary = summarize_dependency_usage(
        dependency_usage
    )

    prioritized_vulnerabilities = build_vulnerability_report(
        package_results,
        dependency_usage
    )
    risk_summary = summarize_risk_levels(
    prioritized_vulnerabilities
)
    reachability_summary = summarize_reachability(
    prioritized_vulnerabilities
)


    return {
        "project": {
            "name": project_path.name,
            "language": "JavaScript"
        },
        "dependency_analysis": {
            **dependency_summary,
            "dependencies": dependency_usage
        },
        "vulnerability_analysis": {
    "total_vulnerabilities": len(
        prioritized_vulnerabilities
    ),
    
    "risk_summary": risk_summary,
    "prioritized_vulnerabilities": prioritized_vulnerabilities
    
},
    "reachability_summary": reachability_summary,
    "analysis_status": "completed"
    }


def analyze_project(project_path: Path) -> dict:
    """Analyze project source code for dependency usage."""

    # Step 1: Find application source files
    source_files = find_source_files(project_path)

    # Step 2: Find imported packages
    imported_packages = find_imported_dependencies(source_files)

    # Step 3: Find declared dependencies
    declared_dependencies = find_declared_dependencies(project_path)

    # Step 4: Compare both lists
    dependency_analysis = compare_dependencies(
        imported_packages,
        declared_dependencies
    )
    dependency_usage = analyze_all_dependency_usage(project_path)
    dependency_summary = summarize_dependency_usage(dependency_usage)

    return {
        "status": "UNKNOWN",
        "source_files_found": len(source_files),
        "imported_packages": imported_packages,
        "declared_dependencies": declared_dependencies,
        "dependency_usage": dependency_usage,
        "dependency_analysis": dependency_analysis,
        "dependency_summary": dependency_summary,
        "reason": (
            "Dependency imports were identified, but "
            "vulnerability-specific reachability has not "
            "yet been established."
        )
    }

