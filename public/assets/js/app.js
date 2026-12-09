// ScamLens client-side helpers (vanilla JS)
document.addEventListener('DOMContentLoaded', () => {
    const textarea = document.getElementById('message');
    const counter = document.getElementById('charCounter');
    const clearBtn = document.getElementById('clearMessageBtn');

    if (!textarea || !counter) {
        return;
    }

    const maxChars = 5000;

    const updateCounter = () => {
        const length = textarea.value.length;
        counter.textContent = `${length.toLocaleString()} / ${maxChars.toLocaleString()}`;
        counter.classList.toggle('text-danger', length >= maxChars);
    };

    textarea.addEventListener('input', updateCounter);
    updateCounter();

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            textarea.value = '';
            updateCounter();
            textarea.focus();
        });
    }
});
