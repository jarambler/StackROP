# StackROP

## 目录结构与用途

```text
StackROP/
├── README.md
├── requirements.txt
├── analyze.py
├── exploits.py
├── 1_ret2text/
│   └── ret2text
├── 2_ret2syscall/
│   └── rop
├── 3_ret2libc1/
│   └── ret2libc1
├── 4_ret2libc2/
│   └── ret2libc2
├── 5_ret2libc3/
│   └── ret2libc3
└── 6_ret2csu_level5/
    ├── level5
    ├── level5.c
    └── ret2csu.py
```

| 路径 | 类型 | 用途 |
|---|---|---|
| `1_ret2text/ret2text` | 公开 i386 ELF 教学目标 | 覆盖返回地址并跳至程序已有的 `secure+0x3d` 调用点。 |
| `2_ret2syscall/rop` | 公开静态 i386 ELF 教学目标 | 使用寄存器控制 gadget 和 `int 0x80` 构造 `execve`。 |
| `3_ret2libc1/ret2libc1` | 公开 i386 ELF 教学目标 | 直接调用 `system@plt`，参数为程序已有的 `/bin/sh`。 |
| `4_ret2libc2/ret2libc2` | 公开 i386 ELF 教学目标 | 先调用 `gets(buf2)` 写入 `/bin/sh`，再调用 `system(buf2)`。 |
| `5_ret2libc3/ret2libc3` | 公开 i386 ELF 教学目标 | 泄露 GOT 中的 libc 地址，再动态计算 `system` 和 `/bin/sh`。 |
| `6_ret2csu_level5/level5` | 公开 amd64 ELF 教学目标 | HITCON level5，利用 `__libc_csu_init` 组织三参数间接调用。 |
| `6_ret2csu_level5/level5.c` | 公开教学源码 | 展示 `read(STDIN_FILENO, buf, 512)` 覆盖 128 字节缓冲区的漏洞来源。 |
| `analyze.py` | 只读分析脚本 | 分析前五个基础 i386 样例的保护、符号、PLT/GOT、`/bin/sh` 与常用 gadget，不启动目标。 |
| `exploits.py` | 利用脚本 | 自动验证前五个基础题，并用 `EX2A_OK` 确认 shell 可执行命令。 |
| `6_ret2csu_level5/ret2csu.py` | 利用脚本 | 单独验证 amd64 ret2csu 的三阶段利用，并用 `EX2A_RETCsu_OK` 确认成功。 |
| `requirements.txt` | 依赖清单 | 固定利用脚本所需的 `pwntools==4.15.1`。 |
| `README.md` | 说明文件 | 说明目录结构、文件用途、运行方法和来源边界。 |

## 运行环境

- WSL Ubuntu 或其他兼容 Linux 环境；
- Python 3；
- i386 动态样例需要 `/lib32/libc.so.6` 和 `/lib/ld-linux.so.2`；
- amd64 `level5` 使用 x86-64 libc；
- Python 依赖由 `requirements.txt` 固定。

建议使用临时虚拟环境，先进入根目录：

```bash
python3 -m venv /tmp/ex2a-venv
source /tmp/ex2a-venv/bin/activate
python -m pip install -r requirements.txt
```

## 运行方式

```bash
# 只读查看前五个基础样例的保护、符号和 gadget
python analyze.py

# 完成前五个基础题
python exploits.py

# 完成中级题目 ret2csu
cd 6_ret2csu_level5
python ret2csu.py
```

正常情况下，基础题依次输出 `PASS 1_ret2text` 至 `PASS 5_ret2libc3`，中级题输出 `PASS ret2csu libc=0x...`。由于 ASLR，libc 基址会在每次运行时变化，应以 `PASS` 和验证标记为成功依据，而不是固定地址。

## 参考来源

- [CTF Wiki：基本 ROP](https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/basic-rop/)
- [CTF Wiki：中级 ROP / ret2csu](https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/medium-rop/)
