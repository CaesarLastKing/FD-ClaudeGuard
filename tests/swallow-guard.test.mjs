import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  scanSwallows,
  checkSwallowBaseline,
  updateSwallowBaseline,
} from "../scripts/swallow-guard.mjs";

function makeWorkspace(filesMap, baselineFiles) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fd-swallow-guard-"));
  for (const [rel, content] of Object.entries(filesMap)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  const baselinePath = path.join(dir, "scripts/swallow-baseline.json");
  if (baselineFiles) {
    fs.mkdirSync(path.dirname(baselinePath), { recursive: true });
    fs.writeFileSync(baselinePath, JSON.stringify({ files: baselineFiles }), "utf8");
  }
  return { dir, baselinePath };
}
const cleanup = (dir) => fs.rmSync(dir, { recursive: true, force: true });

test("scanSwallows：统计 let _ = 调用、.ok(); 丢弃、Result.unwrap_or_default()", () => {
  const src = `
fn f() {
    let _ = fs::remove_file(p);
    let _ = tx.send(1).await;
    foo()
        .ok();
    let s = fs::read_to_string(p).unwrap_or_default();
    let v = serde_json::from_str::<Foo>(&raw).unwrap_or_default();
}
`;
  const r = scanSwallows(src);
  assert.deepEqual(r.items.map((i) => i.kind).sort(), [
    "let_underscore", "let_underscore", "ok_discard", "unwrap_or_default", "unwrap_or_default",
  ]);
  assert.equal(r.count, 5);
});

test("scanSwallows：不误报 Option 链、赋值、let 绑定、纯标识符与 Option 方法", () => {
  const src = `
fn f() -> Option<u8> {
    let a = x.parse::<u8>().ok()?;
    let b = x.parse::<u8>().ok().and_then(|v| v.checked_add(1));
    let c = x.parse::<u8>().ok();
    self.cur = y.parse::<u8>().ok();
    let _ = unused_var;
    let _ = chars.next();
    if let _ = foo() { }
    let n = opt.unwrap_or_default();
    let m = map.get("k").cloned().unwrap_or_default();
    let t = "let _ = fake(); .ok();";
    // let _ = commented();
    Some(1)
}
`;
  assert.equal(scanSwallows(src).count, 0);
});

test("scanSwallows：swallow-ok / 忽略 / 行尾理由 / log_* 窗口豁免", () => {
  const src = `
fn f() {
    // swallow-ok: 退出路径无意义
    let _ = a();
    // 忽略: 文件可能已被删除
    let _ = b();
    let _ = c(); // 文件可能不存在
    let _ = d();
    log_swallow("m", "e", &err);
    let _ = e();
    let _ = f();
}
fn tail() {
    let _ = g();
    let _ = h();
    let _ = i();
    let _ = j();
    let _ = k();
    let _ = l();
    let _ = m();
    let _ = n();
}
`;
  const r = scanSwallows(src);
  // a b c d e f(log 窗口内) 均豁免；tail 中除紧邻 log 的外无 log -> 8 个全计
  assert.equal(r.exempted, 6);
  assert.equal(r.count, 8);
});

test("scanSwallows：#[cfg(test)] 模块内不计入，且不影响其后生产代码", () => {
  const src = `
fn prod() { let _ = a(); }
#[cfg(test)]
mod tests {
    fn t() { let _ = b(); foo().ok(); }
}
fn prod2() { let _ = c(); }
`;
  const r = scanSwallows(src);
  assert.equal(r.count, 2);
  assert.deepEqual(r.items.map((i) => i.line), [2, 7]);
});

test("checkSwallowBaseline：不超基线通过，超基线失败，下降给提示；tests 目录与 tests.rs 被排除", () => {
  const body = "fn f() {\n let _ = a();\n let _ = b();\n}\n";
  const { dir, baselinePath } = makeWorkspace(
    {
      "src-tauri/src/x.rs": body,
      "src-tauri/src/y.rs": "fn f() { let _ = a(); }\n",
      "src-tauri/src/tests.rs": body,
      "src-tauri/src/sub/tests/z.rs": body,
    },
    { "src-tauri/src/x.rs": 2, "src-tauri/src/y.rs": 3, "src-tauri/src/gone.rs": 1 }
  );
  try {
    let r = checkSwallowBaseline({ rootDir: dir, baselinePath });
    assert.deepEqual(r.errors, []);
    assert.equal(r.stats.total, 3);
    assert.ok(r.hints.some((h) => h.includes("y.rs")));
    assert.ok(r.hints.some((h) => h.includes("gone.rs")));

    fs.writeFileSync(path.join(dir, "src-tauri/src/x.rs"), body + "fn g() { let _ = c(); }\n");
    fs.writeFileSync(path.join(dir, "src-tauri/src/new.rs"), "fn g() { let _ = c(); }\n");
    r = checkSwallowBaseline({ rootDir: dir, baselinePath });
    assert.equal(r.errors.length, 2);
    assert.ok(r.errors.some((e) => e.includes("x.rs") && e.includes("基线 2")));
    assert.ok(r.errors.some((e) => e.includes("new.rs") && e.includes("基线 0")));
  } finally {
    cleanup(dir);
  }
});

test("checkSwallowBaseline：缺失基线报错", () => {
  const { dir, baselinePath } = makeWorkspace({ "src-tauri/src/x.rs": "fn f() {}\n" });
  try {
    assert.equal(checkSwallowBaseline({ rootDir: dir, baselinePath }).errors.length, 1);
  } finally {
    cleanup(dir);
  }
});

test("updateSwallowBaseline：首次生成；只降不升；--allow-increase 才能上调", () => {
  const { dir, baselinePath } = makeWorkspace({
    "src-tauri/src/x.rs": "fn f() { let _ = a(); let _ = b(); }\n",
  });
  try {
    let r = updateSwallowBaseline({ rootDir: dir, baselinePath });
    assert.equal(r.ok, true);
    assert.equal(JSON.parse(fs.readFileSync(baselinePath, "utf8")).files["src-tauri/src/x.rs"], 2);

    fs.writeFileSync(path.join(dir, "src-tauri/src/x.rs"), "fn f() { let _ = a(); }\n");
    r = updateSwallowBaseline({ rootDir: dir, baselinePath });
    assert.equal(r.ok, true);
    assert.equal(JSON.parse(fs.readFileSync(baselinePath, "utf8")).files["src-tauri/src/x.rs"], 1);

    fs.writeFileSync(path.join(dir, "src-tauri/src/x.rs"), "fn f() { let _ = a(); let _ = b(); let _ = c(); }\n");
    r = updateSwallowBaseline({ rootDir: dir, baselinePath });
    assert.equal(r.ok, false);
    assert.equal(JSON.parse(fs.readFileSync(baselinePath, "utf8")).files["src-tauri/src/x.rs"], 1);
    r = updateSwallowBaseline({ rootDir: dir, baselinePath, allowIncrease: true });
    assert.equal(r.ok, true);
    assert.equal(JSON.parse(fs.readFileSync(baselinePath, "utf8")).files["src-tauri/src/x.rs"], 3);
  } finally {
    cleanup(dir);
  }
});

test("E8：swallow-guard 扫描范围覆盖 src-tauri/quota-bridge/src，未登记吞错必须拦截", () => {
  const { dir, baselinePath } = makeWorkspace(
    {
      "src-tauri/src/a.rs": "fn a() {}\n",
      "src-tauri/quota-bridge/src/main.rs": "fn m() {\n  let _ = do_work();\n  let _ = do_work2();\n}\n",
    },
    {
      "src-tauri/quota-bridge/src/main.rs": 1,
    }
  );
  try {
    const r = checkSwallowBaseline({ rootDir: dir, baselinePath });
    assert.equal(r.errors.length, 1);
    assert.ok(
      r.errors[0].includes("src-tauri/quota-bridge/src/main.rs") && r.errors[0].includes("超出基线 1"),
      `quota-bridge 吞错超基线必须拦截，实际=${JSON.stringify(r.errors)}`
    );
  } finally {
    cleanup(dir);
  }
});
