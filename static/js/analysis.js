const form = document.querySelector("#analysis-form");
const inputSwitch = form.querySelector(".input-switch");
const modes = [...inputSwitch.querySelectorAll("button")];
const textInput = form.querySelector("#email");
const fileInput = form.querySelector("#email_file");
const count = form.querySelector("#paste-count");

function selectMode(mode) {
    for (const button of modes) {
        const active = button.dataset.mode === mode;
        button.setAttribute("aria-pressed", String(active));
        document.getElementById(button.getAttribute("aria-controls")).hidden = !active;
    }
    const upload = mode === "upload";
    textInput.disabled = upload;
    textInput.required = !upload;
    fileInput.disabled = !upload;
    fileInput.required = upload;
}

function updateCount() {
    count.textContent = `${textInput.value.length.toLocaleString()} / 16,000`;
}

for (const button of modes) {
    button.addEventListener("click", () => selectMode(button.dataset.mode));
}
textInput.addEventListener("input", updateCount);
fileInput.addEventListener("change", () => {
    const file = fileInput.files[0];
    let problem = "";
    if (file && !file.name.toLowerCase().endsWith(".eml")) {
        problem = "Select an .eml file.";
    } else if (file && file.size > 2 * 1024 * 1024) {
        problem = "The selected file exceeds 2 MiB.";
    }
    fileInput.setCustomValidity(problem);
    if (problem) fileInput.reportValidity();
});
inputSwitch.hidden = false;
count.hidden = false;
selectMode(form.dataset.mode);
updateCount();
