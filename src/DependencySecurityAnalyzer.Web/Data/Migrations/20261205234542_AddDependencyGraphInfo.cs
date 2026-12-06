using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DependencySecurityAnalyzer.Web.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddDependencyGraphInfo : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "DuplicateDependencyCount",
                table: "AnalysisRuns",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<bool>(
                name: "HasDependencyData",
                table: "AnalysisRuns",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<string>(
                name: "ImportWarnings",
                table: "AnalysisRuns",
                type: "TEXT",
                nullable: false,
                defaultValue: "[]");

            migrationBuilder.AddColumn<int>(
                name: "MissingDependsOnCount",
                table: "AnalysisRuns",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "MissingRefCount",
                table: "AnalysisRuns",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "SelfReferenceCount",
                table: "AnalysisRuns",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DuplicateDependencyCount",
                table: "AnalysisRuns");

            migrationBuilder.DropColumn(
                name: "HasDependencyData",
                table: "AnalysisRuns");

            migrationBuilder.DropColumn(
                name: "ImportWarnings",
                table: "AnalysisRuns");

            migrationBuilder.DropColumn(
                name: "MissingDependsOnCount",
                table: "AnalysisRuns");

            migrationBuilder.DropColumn(
                name: "MissingRefCount",
                table: "AnalysisRuns");

            migrationBuilder.DropColumn(
                name: "SelfReferenceCount",
                table: "AnalysisRuns");
        }
    }
}
