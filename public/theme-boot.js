/* 首帧同步主题初始化（外置同源脚本，零内联 script，彻底消除浅色模式下冷启动/切页闪黑） */
(function () {
  try {
    var params = new URLSearchParams(window.location.search);
    var urlTheme = params.get("theme");
    var saved = window.localStorage.getItem("fd-guard-theme");
    var resolved =
      urlTheme === "light" || urlTheme === "dark"
        ? urlTheme
        : saved === "light" || saved === "dark"
          ? saved
          : "dark";
    document.documentElement.setAttribute("data-theme", resolved);
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
