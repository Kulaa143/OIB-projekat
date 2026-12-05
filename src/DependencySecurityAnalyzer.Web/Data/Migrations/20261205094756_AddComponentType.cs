using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace DependencySecurityAnalyzer.Web.Data.Migrations
{
    /// <inheritdoc />
    public partial class AddComponentType : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Type",
                table: "Components",
                type: "TEXT",
                maxLength: 50,
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Type",
                table: "Components");
        }
    }
}
