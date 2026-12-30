#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WorkBuddy 云端满血全家桶运行器（每日签到 100 积分 + 成长中心小小熊旅行/收礼/任务/补登/开盲盒）。

原理：
  1. 优先用环境变量 WB_REFRESH_TOKEN 换取新鲜的明文接口令牌（复用 workbuddy_checkin.py）；
  2. 自动从 JWT 第二段载荷读取 sub 作为 account.uid（零额外 Secret，不输出任何明文）；
  3. 写入仅当前用户可读的临时凭据文件（0600），调用 signin_growth.py（来源 MIT 开源项目
     88lin/workbuddy-auto-signin）执行 auto（或 --check-only 时仅查 status）；
  4. 无论成功与否，finally 立即删除临时凭据文件；
  5. 输出严格脱敏的中文战报到 stdout 与 GitHub Step Summary，并复用已配置的通知通道。
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import workbuddy_checkin as wb_ci  # noqa: E402


def _decode_jwt_uid(access_token):
    parts = (access_token or "").split(".")
    if len(parts) < 2:
        return ""
    seg = parts[1]
    pad = "=" * (-len(seg) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(seg + pad).decode("utf-8", "replace"))
    except Exception:
        return ""
    if not isinstance(payload, dict):
        return ""
    for key in ("sub", "uid", "userId", "user_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _resolve_token_and_domain():
    dummy = {"detail": {}}
    token, domain, err = wb_ci.resolve_credential(dummy)
    if err or not token:
        return None, None, None, err or "未能取得可用凭据"
    uid = (os.environ.get("WB_UID") or "").strip() or _decode_jwt_uid(token)
    if not uid:
        return None, None, None, "无法从接口令牌解析账号 ID（sub），可补充 Secret WB_UID"
    return token, domain or "www.workbuddy.cn", uid, None


def _sanitize_payload(raw_obj, check_only, returncode):
    """白名单脱敏：保留可读战报与数值指标，彻底过滤任何令牌/账号ID/本地路径。"""
    if not isinstance(raw_obj, dict):
        return {
            "ok": False,
            "result": "PARSE_ERROR",
            "report": "成长中心脚本未返回有效 JSON",
            "needs_attention": True,
        }

    needs_attention = bool(raw_obj.get("needs_attention"))

    # 分支 1：status（--check-only）
    if check_only or raw_obj.get("step") == "status":
        http_code = raw_obj.get("http")
        body = raw_obj.get("body") if isinstance(raw_obj.get("body"), dict) else {}
        data = body.get("data") if isinstance(body.get("data"), dict) else {}
        ok = (returncode == 0 and http_code == 200 and body.get("code") == 0 and not needs_attention)
        today_signed = data.get("today_checked_in")
        total_credits = data.get("total_credits")
        streak_days = data.get("streak_days")
        daily_credit = data.get("daily_credit")
        report = (
            f"状态查询成功：今日{'已签到' if today_signed else '未签到'}，"
            f"每日 {daily_credit} 积分，连续签到 {streak_days} 天，累计签到积分 {total_credits}"
            if ok else (raw_obj.get("report") or f"状态查询失败（HTTP {http_code}）")
        )
        return {
            "ok": ok,
            "result": "CHECK_ONLY_OK" if ok else "CHECK_ONLY_FAIL",
            "today_checked_in": today_signed,
            "daily_credit": daily_credit,
            "streak_days": streak_days,
            "total_credits": total_credits,
            "report": report,
            "needs_attention": needs_attention,
        }

    # 分支 2：auto / growth（完整执行：每日签到 + 成长中心全家桶）
    res_code = str(raw_obj.get("result") or "")
    ok = (returncode == 0 and not needs_attention and res_code.upper() not in ("ERROR", "AUTH_ERROR", "FAIL", "FAILED"))
    safe = {
        "ok": ok,
        "result": res_code or ("OK" if ok else "ERROR"),
        "report": raw_obj.get("report") or "",
        "needs_attention": needs_attention,
    }
    for key in ("credits_gained", "energy", "streak_days", "remaining_credits", "total_credits", "idle", "error", "error_code"):
        if key in raw_obj:
            safe[key] = raw_obj[key]

    # 若包含 checkin / growth 子对象也做白名单透传
    if isinstance(raw_obj.get("checkin"), dict):
        ck = raw_obj["checkin"]
        safe["checkin"] = {
            k: ck[k] for k in ("result", "report", "credits_gained", "streak_days", "total_credits", "needs_attention")
            if k in ck
        }
    if isinstance(raw_obj.get("growth"), dict):
        gr = raw_obj["growth"]
        safe["growth"] = {
            k: gr[k] for k in ("result", "report", "credits_gained", "energy", "streak_days", "remaining_credits", "idle", "needs_attention")
            if k in gr
        }
    elif isinstance(raw_obj.get("growth"), str):
        # signin_growth.py 的 auto 把成长中心（含小熊旅行）结论写成字符串；
        # 只透传业务结论，便于在摘要里确认旅行/收礼/派出状态。
        safe["growth_report"] = raw_obj["growth"][:800]
    if isinstance(raw_obj.get("pending_activities"), list):
        safe["pending_activities"] = [
            {k: item[k] for k in ("title", "reward_credit") if isinstance(item, dict) and k in item}
            for item in raw_obj["pending_activities"][:10]
        ]
    return safe


def _write_summary(summary_path, safe_res, check_only):
    if not summary_path:
        return
    mode_label = "仅查询（只读）" if check_only else "每日签到 100 分 + 成长中心（小小熊旅游 / 收礼 / 任务 / 补登 / 盲盒）"
    status_icon = "✅ 成功" if safe_res.get("ok") else "❌ 失败"
    report = safe_res.get("report") or "（无详细说明）"
    lines = [
        "## 🐻 WorkBuddy 云端满血自动化战报",
        "",
        f"- **执行模式**：{mode_label}",
        f"- **最终状态**：{status_icon}（`{safe_res.get('result')}`）",
        f"- **一句话战报**：{report}",
    ]
    if safe_res.get("remaining_credits") is not None:
        lines.append(f"- **当前剩余可用积分**：`{safe_res['remaining_credits']}`")
    if safe_res.get("streak_days") is not None:
        lines.append(f"- **连续签到天数**：`{safe_res['streak_days']}` 天")
    if safe_res.get("energy") is not None:
        lines.append(f"- **成长能量**：`{safe_res['energy']}`")
    if safe_res.get("growth_report"):
        lines.append(f"- **成长中心/小熊旅行**：{safe_res['growth_report']}")
    if safe_res.get("needs_attention"):
        lines.append("- **⚠️ 提醒**：需要人工关注（可能是凭据即将失效或接口变更）")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(safe_res, ensure_ascii=False, indent=2))
    lines.append("```")
    lines.append("")
    with open(summary_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))


def _send_notification(safe_res, check_only):
    if check_only:
        return
    cfg = wb_ci.load_notify_config()
    if not cfg:
        return
    ok = bool(safe_res.get("ok"))
    needs_att = bool(safe_res.get("needs_attention"))
    report = safe_res.get("report") or ""
    if not ok or needs_att:
        title = "⚠️ WorkBuddy 云端自动领积分异常"
        body = f"### ⚠️ WorkBuddy 云端自动领积分异常\n\n{report}\n"
        wb_ci.dispatch_notify(cfg, title, body)
    elif cfg.get("success_notify"):
        title = "✅ WorkBuddy 签到与小熊旅行已执行"
        body = f"### ✅ WorkBuddy 云端满血战报\n\n{report}\n"
        wb_ci.dispatch_notify(cfg, title, body)


def main():
    ap = argparse.ArgumentParser(description="WorkBuddy 云端满血自动签到与成长中心运行器")
    ap.add_argument("--check-only", action="store_true", help="仅查询状态，不执行领取或派旅行")
    ap.add_argument("--no-notify", action="store_true", help="跳过通知推送")
    ap.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY", ""), help="Markdown 摘要输出文件")
    args = ap.parse_args()

    token, domain, uid, err = _resolve_token_and_domain()
    if err:
        fail_obj = {"ok": False, "result": "AUTH_ERROR", "report": err, "needs_attention": True}
        print(json.dumps(fail_obj, ensure_ascii=False, indent=2))
        _write_summary(args.summary_file, fail_obj, args.check_only)
        if not args.no_notify:
            _send_notification(fail_obj, args.check_only)
        return 1

    growth_script = os.path.join(SCRIPT_DIR, "signin_growth.py")
    if not os.path.isfile(growth_script):
        fail_obj = {"ok": False, "result": "SCRIPT_MISSING", "report": "缺少 scripts/signin_growth.py", "needs_attention": True}
        print(json.dumps(fail_obj, ensure_ascii=False, indent=2))
        return 1

    session_doc = {
        "auth": {
            "accessToken": token,
            "domain": domain,
        },
        "account": {
            "uid": uid,
        },
    }

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="wb_ci_sess_", suffix=".json")
        try:
            os.chmod(tmp_path, 0o600)
        except Exception:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(session_doc, f)

        sub_env = os.environ.copy()
        sub_env["WORKBUDDY_AUTH_FILE"] = tmp_path
        sub_env["WORKBUDDY_GROWTH_LOG_EMPTY"] = "1"
        sub_env["PYTHONIOENCODING"] = "utf-8"

        sub_cmd = "status" if args.check_only else "auto"
        proc = subprocess.run(
            [sys.executable, growth_script, sub_cmd],
            env=sub_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    raw_out = (proc.stdout or "").strip()
    parsed = None
    for line in reversed(raw_out.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                break
            except Exception:
                continue

    safe_res = _sanitize_payload(parsed, args.check_only, proc.returncode)
    print(json.dumps(safe_res, ensure_ascii=False, indent=2))
    _write_summary(args.summary_file, safe_res, args.check_only)
    if not args.no_notify:
        _send_notification(safe_res, args.check_only)

    return 0 if safe_res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
