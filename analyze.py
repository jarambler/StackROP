"""只读分析五个基础 ROP 教学二进制的保护、符号和 gadget"""

from pathlib import Path

from pwn import ELF, ROP, context

context.log_level = "error"  # 只保留脚本主动输出的分析结果

ROOT = Path(__file__).resolve().parent
# ret2csu 是 amd64 中级题，由其目录中的独立脚本完成分析和验证
TARGETS = {
    "ret2text": ROOT / "1_ret2text" / "ret2text",
    "ret2syscall": ROOT / "2_ret2syscall" / "rop",
    "ret2libc1": ROOT / "3_ret2libc1" / "ret2libc1",
    "ret2libc2": ROOT / "4_ret2libc2" / "ret2libc2",
    "ret2libc3": ROOT / "5_ret2libc3" / "ret2libc3",
}


def addr(elf, name):
    """将存在的符号地址格式化，不存在时用短横线表示"""
    value = elf.symbols.get(name)
    return f"0x{value:x}" if value is not None else "-"


for name, path in TARGETS.items():
    # 仅解析 ELF 元数据，不启动目标程序或发送利用载荷
    elf = ELF(str(path), checksec=False)
    print(f"[{name}] {elf.arch}/{elf.bits}")
    print("  " + elf.checksec().replace("\n", " "))
    print("  main=" + addr(elf, "main") + " secure=" + addr(elf, "secure"))
    # 输出常用函数的 PLT/GOT 项，便于判断可复用的调用入口和泄露点
    for symbol in ("system", "gets", "puts", "read", "write", "__libc_start_main"):
        if symbol in elf.plt:
            print(f"  plt[{symbol}]={elf.plt[symbol]:#x}")
        if symbol in elf.got:
            print(f"  got[{symbol}]={elf.got[symbol]:#x}")
    # 搜索题目是否已提供可作为命令参数的 /bin/sh 字符串
    strings = list(elf.search(b"/bin/sh\x00"))
    print("  /bin/sh=" + (f"{strings[0]:#x}" if strings else "-"))
    # 搜索 ret2syscall 等题目常用的寄存器控制 gadget
    rop = ROP(elf)
    for description, gadgets in {
        "pop eax; ret": ["pop eax", "ret"],
        "pop ebx; ret": ["pop ebx", "ret"],
        "pop ecx; pop ebx; ret": ["pop ecx", "pop ebx", "ret"],
        "pop edx; ret": ["pop edx", "ret"],
        "int 0x80": ["int 0x80"],
    }.items():
        matches = rop.find_gadget(gadgets)
        print(f"  gadget {description}=" + (f"{matches.address:#x}" if matches else "-"))
