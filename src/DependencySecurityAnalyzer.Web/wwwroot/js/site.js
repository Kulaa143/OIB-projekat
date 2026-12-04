// Toggles the sidebar on small screens.
document.addEventListener("DOMContentLoaded", function () {
    var toggle = document.getElementById("sidebarToggle");
    var sidebar = document.getElementById("appSidebar");
    if (!toggle || !sidebar) {
        return;
    }

    toggle.addEventListener("click", function () {
        var isOpen = sidebar.classList.toggle("open");
        toggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
});
