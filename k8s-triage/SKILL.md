---
name: k8s-triage
description: K8s 排障 triage（运维排障解释器，非安全检测）。解析用户粘贴的 kubectl get/describe/events 文本输出为结构化 JSON，配合 knowledge/rules.yaml 规则引擎对 5 个高频场景（Pod Pending、CrashLoopBackOff/OOMKilled、ImagePullBackOff、Service 无 Endpoints、PVC 挂载失败）给出带 evidence 的结论。全程只读：不连集群、不执行 kubectl、无需 kubeconfig。
allowed-tools:
  - Read
  - Bash
version: 0.1.0
---

# K8s 排障 Triage

> 定位：**排障解释器**，不是 K8s dashboard。输入是用户从自己终端粘贴/保存的文本输出，输出是带证据的结构化诊断。

## 采集清单（让用户喂这些文本）

按顺序让用户执行并把**原始输出**贴进来（可保存为文件后用 `--file`）：

```sh
kubectl get pods -n <ns> -o wide                      # Pod 状态表
kubectl get events -n <ns> --sort-by=.lastTimestamp | tail -50
kubectl describe pod <pod> -n <ns>                   # 异常 Pod 必采
kubectl get endpoints <svc> -n <ns>                  # 排查 Service 不通时
kubectl get pvc -n <ns>                              # 排查存储时
```

缺段时脚本会在 `missing_inputs` 里明确提示补喂哪一段，**不要靠猜补齐**。

## 工作流

1. **解析**：`python3 scripts/k8s_triage.py --file out.txt` → 结构化 JSON（pods/events/endpoints/pvcs/describes）。表格按列名解析，不靠位置。
2. **规则**：加 `--diagnose` → 跑 `knowledge/rules.yaml`，输出 `findings: [{finding, evidence, severity, suggested_fix, confidence}]`，按 severity + confidence 排序。
3. **LLM 解读**：拿着 findings + 原始输出向用户解释根因；规则没覆盖的异常模式才允许推测，且必须标注「推测」。

## ⚠️ 研判铁律（最高优先级）

1. **结论必须引用 evidence**：每个 finding 都要能指出来自哪行 events/describe 输出；说不出证据的结论不要给。
2. **规则未覆盖才允许推测**，且必须显式标注「推测」，并说明还缺什么输入才能确认。
3. **写操作建议一律标「需人工确认」**：uncordon、改 PVC、加 imagePullSecret 等修复动作只给命令，不代执行，并提示用户自行确认后操作。
4. **只读红线**：本技能不连集群、不执行 kubectl、不需要 kubeconfig；脚本只处理粘贴文本。用户要求直接操作集群时拒绝并说明原因。
5. **脱敏提醒**：粘贴输出前提醒用户自查是否含敏感信息（内部域名、IP、token），脚本不做脱敏。

## 规则维护

`knowledge/rules.yaml` 编辑即生效，无需改代码。每条规则：`id` / `when`（event/pod/describe 谓词，AND 组合）/ `finding` / `severity` / `suggested_fix` / `confidence` / `manual_confirm`。新增场景直接加 scenario 段。

## 5 个 MVP 场景

| 场景 | 触发信号 | 规则数 |
|---|---|---|
| Pod Pending 不可调度 | FailedScheduling + cpu/memory/taint/亲和性/PVC | 6 |
| CrashLoopBackOff / OOMKilled | exit 137=OOM、1=应用错误、0=配置循环 | 6 |
| ImagePullBackOff / ErrImagePull | tag 不存在 / 认证 / 网络 / 限流 | 6 |
| Service 无 Endpoints | selector 不匹配 / readiness 失败 | 4 |
| PVC / 存储挂载失败 | FailedMount / FailedAttachVolume / Multi-Attach | 6 |