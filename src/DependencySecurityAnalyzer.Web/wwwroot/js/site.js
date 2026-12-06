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

// Forms marked with "js-loading-form" show a spinner and disable the button while the server works
// (e.g. the OSV.dev check, which can take a while). Prevents sending the same request twice.
document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form.js-loading-form").forEach(function (form) {
        form.addEventListener("submit", function () {
            var button = form.querySelector("button[type=submit]");
            if (!button) {
                return;
            }

            button.disabled = true;
            var spinner = button.querySelector(".spinner-border");
            if (spinner) {
                spinner.classList.remove("d-none");
            }

            var label = button.querySelector(".js-label");
            if (label) {
                label.textContent = "Provera u toku…";
            }
        });
    });
});
