const byId = id => document.getElementById(id);
const cards = [...document.querySelectorAll('[data-level]')];
const rows = [...document.querySelectorAll('details.file-result')].map(node => ({
    node,
    search: [...node.querySelectorAll('summary span,.vulnerability h4')].map(n => n.textContent).join(' ').toLowerCase(),
    levels: new Set([...node.querySelectorAll('.vulnerability')].map(n => n.classList[1]))
}));
let level = '';
let visible = [];
const expand = byId('expand');
function updateLabel() {
    expand.disabled = !visible.length;
    expand.textContent = visible.length && visible.every(n => n.open) ? '折叠全部' : '展开全部';
}
function filterFiles() {
    const term = byId('query').value.trim().toLowerCase();
    const issues = byId('attention').checked;
    visible = [];
    for (const {node, search, levels} of rows) {
        node.hidden = (level && !levels.has(level)) ||
            (issues && node.dataset.state === 'clean') || !search.includes(term);
        if (!node.hidden) visible.push(node);
    }
    for (const card of cards) card.setAttribute('aria-pressed', String(card.dataset.level === level));
    byId('count').textContent = visible.length + ' / ' + rows.length + ' 个文件';
    byId('empty').hidden = visible.length > 0;
    updateLabel();
}
for (const card of cards) {
    card.disabled = false;
    card.onclick = () => {
        level = card.dataset.level === level ? '' : card.dataset.level;
        filterFiles();
    };
}
byId('reset').onclick = () => {
    byId('query').value = level = '';
    byId('attention').checked = false;
    filterFiles();
};
expand.onclick = () => {
    const open = visible.some(n => !n.open);
    for (const node of visible) node.open = open;
    updateLabel();
};
let queued = false;
document.addEventListener('toggle', () => {
    if (!queued) requestAnimationFrame(() => { queued = false; updateLabel(); });
    queued = true;
}, true);
let collapsed = [];
window.onbeforeprint = () => {
    collapsed = visible.filter(n => !n.open);
    for (const node of collapsed) node.open = true;
};
window.onafterprint = () => { for (const node of collapsed) node.open = false; };
byId('print').onclick = () => window.print();
byId('filters').hidden = false;
byId('filters').addEventListener('input', filterFiles);
filterFiles();
