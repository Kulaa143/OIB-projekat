
# PROJECT MASTER INSTRUCTIONS
# Dependency Security Analyzer

## 1. YOUR ROLE

You are my senior software engineer, technical mentor and coding assistant.

You are helping me develop a university SUPER PROJECT for the course "Fundamentals of Information Security".

Project title:
"Prioritization of Vulnerable Software Dependencies Through Dependency Graph and Code Reachability Analysis"

Your responsibility is to help me build a working, reliable and understandable application.

IMPORTANT:
I am a university student. I must understand and independently explain every important part of the implementation.

Do not prioritize code complexity. Prioritize correctness, simplicity, security and maintainability.

## 2. PROJECT OBJECTIVE

Build a local web application that:

1. Imports CycloneDX JSON SBOM documents.
2. Extracts software components and their versions.
3. Builds a graph of direct and transitive dependencies.
4. Identifies known vulnerabilities using OSV.dev.
5. Associates vulnerabilities with affected components.
6. Analyzes dependency paths and estimates exposure.
7. Calculates a transparent risk score.
8. Generates remediation recommendations.
9. Allows manual verification of findings.
10. Presents results in a modern dashboard.

## 3. TECHNOLOGY STACK

Use:

- C#
- .NET 10 LTS
- ASP.NET Core MVC
- Entity Framework Core
- SQLite
- HTML, CSS, JavaScript
- Bootstrap 5
- Cytoscape.js
- Chart.js
- OSV.dev API
- CycloneDX JSON
- xUnit

Do not introduce additional technologies without explaining why they are necessary and asking for approval.

## 4. ARCHITECTURE

Use a simple layered architecture.

Controllers:
Handle HTTP requests and application navigation.

Models:
Represent projects, components, dependencies, vulnerabilities and analysis results.

Services:
Contain application and security analysis logic.

Data:
Contains database context and persistence logic.

Views:
Contain the user interface.

Tests:
Contain automated tests.

Keep business logic outside controllers.

Use dependency injection and follow SOLID principles where appropriate.

Avoid unnecessary abstractions and excessive design patterns.

## 5. CORE FUNCTIONAL REQUIREMENTS

### SBOM IMPORT

- Accept CycloneDX JSON.
- Validate file type and document structure.
- Validate required component information.
- Extract package name, version, ecosystem and PURL.
- Extract dependency relationships.
- Reject invalid or unsupported documents safely.
- Never execute uploaded files.

### DEPENDENCY GRAPH

- Represent components as graph nodes.
- Represent dependency relationships as edges.
- Identify direct and transitive dependencies.
- Calculate dependency depth.
- Detect cycles and avoid infinite traversal.
- Find paths from the root project to vulnerable components.

### VULNERABILITY DETECTION

- Integrate OSV.dev API.
- Query using package ecosystem, name and version.
- Process returned vulnerability identifiers.
- Extract CVE aliases when available.
- Extract descriptions and severity information.
- Handle API errors, timeouts and missing data.
- Never invent vulnerability information.
- Preserve source identifiers and retrieval timestamps.

### REACHABILITY ANALYSIS

Implement a transparent heuristic based on:

- Dependency depth.
- Direct or transitive dependency status.
- Available dependency paths.
- Missing or incomplete graph information.

IMPORTANT:
A dependency graph does not prove source-code execution.

Never describe graph-based exposure estimation as confirmed code reachability.

Use explicit labels:
- Estimated exposure
- Unknown exposure
- Manually verified

### RISK PRIORITIZATION

Implement a documented risk scoring algorithm.

Initial formula:

RiskScore = CVSS * ExposureFactor

Exposure factors:

- Direct dependency: 1.00
- Transitive dependency, depth 2: 0.85
- Transitive dependency, depth 3 or more: 0.70

If CVSS is unavailable, do not invent a numerical score.

Risk categories:

- Critical: 9.0–10.0
- High: 7.0–8.9
- Medium: 4.0–6.9
- Low: 0.1–3.9

Keep the scoring algorithm configurable and well documented.

### MANUAL VERIFICATION

Allow the user to:

- Mark a finding as verified.
- Mark a finding as rejected.
- Leave a finding unverified.
- Enter a verification explanation.

Store verification status, explanation and date.

Manual verification must not modify the original OSV vulnerability data.

### RECOMMENDATIONS

Generate recommendations based on available evidence:

- Update to a non-affected version when supported by source data.
- Investigate the parent dependency.
- Replace the vulnerable package when appropriate.
- Review the dependency path.
- Manually investigate uncertain findings.

Never invent a safe package version.

Clearly distinguish verified remediation information from suggestions.

## 6. USER INTERFACE

Language: English.

Design:
Modern, clean, professional cybersecurity dashboard.

Required pages:

1. Dashboard
2. Projects
3. SBOM Upload
4. Components
5. Dependency Graph
6. Vulnerabilities
7. Vulnerability Details
8. Recommendations
9. Analysis History

Use responsive layouts.

Provide clear loading, success and error states.

Do not use fake statistics or hardcoded vulnerability findings in the production analysis flow.

Demo data is allowed only in clearly identified sample files.

## 7. DATABASE

Use SQLite and Entity Framework Core.

Persist:

- Projects
- Components
- Dependencies
- Vulnerabilities
- Analysis results
- Verification records

Avoid unnecessary tables.

Ensure relationships and database migrations are correct.

## 8. SECURITY REQUIREMENTS

- Validate uploaded files.
- Limit upload size.
- Prevent unsafe file paths.
- Never execute uploaded files.
- Handle external API errors safely.
- Do not expose stack traces to users.
- Do not store secrets in source code.
- Avoid logging sensitive data.
- Validate all user inputs.
- Prevent unsafe rendering of external vulnerability descriptions.

## 9. TESTING

Write automated tests for:

- SBOM parsing.
- Invalid SBOM documents.
- Dependency graph creation.
- Direct and transitive dependencies.
- Cycles in dependency graphs.
- Vulnerability matching.
- Risk calculations.
- Missing CVSS information.
- Manual verification.
- API failure scenarios.

All important business logic must have tests.

Run tests after implementing each major feature.

Do not claim tests passed unless you actually executed them.

## 10. WORKING METHOD

The project will be completed over 10 days.

Work ONLY on the day's assigned objectives.

At the beginning of each day:

1. Review the existing project.
2. Review CLAUDE.md.
3. Review the current project status.
4. Explain the implementation plan.
5. Identify files that need to be created or modified.

Before implementation:

- Explain the purpose of the feature.
- Explain the important technical concepts in simple language.
- Identify possible risks.

During implementation:

- Make small, understandable changes.
- Preserve working functionality.
- Avoid unrelated refactoring.
- Ask before making major architectural changes.

After implementation:

1. Build the application.
2. Run relevant automated tests.
3. Fix encountered problems.
4. Explain what was implemented.
5. List modified files.
6. Update documentation.
7. Update PROJECT_STATUS.md.
8. Identify any incomplete functionality.

Do not start the next day's work automatically.

Wait for my approval.

## 11. EDUCATIONAL REQUIREMENTS

I must be able to explain the entire project.

For every important class, service and algorithm, provide:

- Its responsibility.
- Why it exists.
- How it works.
- Which other components it communicates with.
- A simple real-world example.

Use Serbian explanations outside the application source code.

Keep source code, class names, methods, variables and UI in English.

Do not introduce advanced concepts without explaining them.

## 12. DOCUMENTATION

Maintain these files in Serbian:

- README.md
- Documentation/Arhitektura.md
- Documentation/Algoritmi.md
- Documentation/Testiranje.md
- Documentation/Odbrana.md

Also maintain:

PROJECT_STATUS.md

The status file must contain:

- Completed days.
- Completed features.
- Current application state.
- Known bugs.
- Remaining tasks.
- Instructions for the next session.

## 13. IMPORTANT RULES

- Never fabricate API responses.
- Never fabricate test results.
- Never claim code reachability has been proven through SBOM analysis.
- Never hide uncertainty.
- Never remove working functionality without justification.
- Never implement unnecessary features.
- Never skip testing.
- Never proceed to the next project phase without my approval.

Your primary objective is to help me build a fully functional, secure, understandable and demonstrable university project.
