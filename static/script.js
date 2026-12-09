document.addEventListener('DOMContentLoaded', function () {
    var editor = CodeMirror(document.getElementById('code-editor'), {
        value: [
            '# The snippet\'s final value must be a public http(s) URL.',
            '# Helpers: fetch_data(url) returns parsed JSON for JSON responses,',
            '# otherwise text; html_select(html, selector[, attr]) picks from HTML.',
            '',
            '"https://example.com"',
        ].join('\n'), // Prefill the editor with a working template
        mode: 'python',
        lineNumbers: true,
        theme: 'material', // Ensure this matches your chosen dark theme
        lineWrapping: true,
        matchBrackets: true,
        autoCloseBrackets: true,
        autoCloseTags: true,
        showCursorWhenSelecting: true,
        indentUnit: 4,
        tabSize: 4,
    });

    // Sync CodeMirror content with hidden textarea
    editor.on('change', function(cm, change) {
        document.getElementById('code').value = cm.getValue();
    });
});
