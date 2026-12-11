const menuToggle = document.querySelector(".nav-toggle");
const workspaceNav = document.getElementById("workspace-nav");
const narrowWorkspace = window.matchMedia("(max-width: 700px)");

function setMenu(open) {
    workspaceNav.hidden = !open;
    menuToggle.setAttribute("aria-expanded", String(open));
}

function adaptMenu() {
    menuToggle.hidden = !narrowWorkspace.matches;
    setMenu(!narrowWorkspace.matches);
}

menuToggle.addEventListener("click", () => setMenu(workspaceNav.hidden));
narrowWorkspace.addEventListener("change", adaptMenu);
adaptMenu();
