// Preserve diagnostics expansion through the existing periodic page refresh.
const diagnostics = document.getElementById('monitoring-diagnostics');
const storageKey = 'phishield.mailbox.diagnostics';
if (diagnostics) {
    try { diagnostics.open = sessionStorage.getItem(storageKey) === 'open'; } catch (_) {}
    diagnostics.addEventListener('toggle', () => {
        try { sessionStorage.setItem(storageKey, diagnostics.open ? 'open' : 'closed'); } catch (_) {}
    });
}
function refreshMailbox() {
    // Do not interrupt a user who is choosing a statistics period.
    if (document.activeElement && document.activeElement.closest('.mailbox-period')) {
        window.setTimeout(refreshMailbox, 10000);
        return;
    }
    window.location.reload();
}
window.setTimeout(refreshMailbox, 10000);
