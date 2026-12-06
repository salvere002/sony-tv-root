import subprocess, sys, os
V, OUT = sys.argv[1]  # path to the rebuilt kernel ELF, sys.argv[2]
BASE = 0xffffff8008000000
nm = subprocess.run(["aarch64-linux-gnu-nm","-S","--defined-only",V],capture_output=True,text=True).stdout
text=[]; ro=[]
for l in nm.splitlines():
    p=l.split()
    if len(p)==4: a,s,t,n = int(p[0],16), int(p[1],16), p[2], p[3]
    elif len(p)==3: a,s,t,n = int(p[0],16), 0, p[1], p[2]
    else: continue
    if a < BASE: continue
    off = a - BASE
    if off > 0x7fffffff: continue
    if t in ('t','T') and s: text.append((off, min(s,0x7fffffff)))
    elif t in ('r','R') and s: ro.append((off, min(s,0x7fffffff)))
def emit(arr, fn, macro, name, guard):
    arr = sorted(arr)
    with open(os.path.join(OUT, fn), "w") as f:
        f.write("/* auto-generated (delta sizes) from the device kernel ELF (%s) BASE 0x%x */\n" % (os.path.basename(V), BASE))
        f.write("#ifndef %s\n#define %s\n" % (guard, guard))
        f.write("#define %s %d\n" % (macro, len(arr)))
        f.write("static const unsigned int %s[] = {\n" % name)
        for i in range(0, len(arr), 6):
            f.write("    " + ", ".join("0x%x, 0x%x" % x for x in arr[i:i+6]) + ",\n")
        f.write("};\n#endif\n")
emit(text, "text_syms.h", "TEXT_SYM_COUNT", "text_syms", "TEXT_SYMS_H")
emit(ro,   "ro_syms.h",   "RO_SYM_COUNT",   "ro_syms",   "RO_SYMS_H")
print("text", len(text), "ro", len(ro))
