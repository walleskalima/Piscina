#!/usr/bin/env python3
# mini moulinette - corretor de treino para a Piscina da 42
# uso: python3 moulinette.py shell00 | shell01 | c00 | c01 | all
import os, sys, subprocess, tarfile, tempfile, shutil, time, re, stat, random

G, R, Y, B, D, N = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m"


class KO(Exception):
    pass


def sh(cmd, cwd=None, env=None, inp=None, timeout=10):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        p = subprocess.run(cmd, cwd=cwd, env=e, input=inp, capture_output=True, timeout=timeout,
                           shell=isinstance(cmd, str), executable="/bin/bash" if isinstance(cmd, str) else None)
        return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        raise KO("demorou demais (loop infinito?)")


def show(s):
    s = s.replace("\n", "$\n")
    return s if s.endswith("\n") else s + "  (sem quebra de linha no final)"


def same(got, exp, what="saída"):
    if got != exp:
        g = got if len(got) < 600 else got[:600] + "..."
        x = exp if len(exp) < 600 else exp[:600] + "..."
        raise KO(f"{what} diferente do esperado\n      esperado:\n{indent(show(x))}\n      recebido:\n{indent(show(g))}")


def indent(s):
    return "\n".join("        " + l for l in s.split("\n"))


def find_dir(root, name):
    for cur, dirs, _ in os.walk(root):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d != "node_modules"]
        for d in dirs:
            if d.lower() == name.lower():
                return os.path.join(cur, d)
    return None


def need(ex, *files):
    if not os.path.isdir(ex):
        raise KO(f"pasta {os.path.basename(ex)}/ não encontrada")
    for f in files:
        if not os.path.exists(os.path.join(ex, f)):
            raise KO(f"arquivo '{f}' não encontrado em {os.path.basename(ex)}/")
    extra = [f for f in os.listdir(ex) if f not in files and not f.startswith(".")]
    return extra


def read(p, mode="r"):
    with open(p, mode) as f:
        return f.read()


def hm(t):
    lt = time.localtime(t)
    return (lt.tm_mon, lt.tm_mday, lt.tm_hour, lt.tm_min)


# ------------------------------------------------------------------ SHELL 00
def s00_ex00(ex):
    need(ex, "z")
    same(read(os.path.join(ex, "z")), "Z\n", "conteúdo do z")


def check_member(m, name, kind, mode, size, when):
    tipo = {"d": m.isdir(), "-": m.isfile(), "l": m.issym(), "h": m.islnk()}
    if not tipo[kind]:
        raise KO(f"{name}: tipo errado (esperado {'pasta' if kind == 'd' else 'link' if kind == 'l' else 'arquivo'})")
    if mode is not None and (m.mode & 0o777) != mode:
        raise KO(f"{name}: permissões {stat.filemode(m.mode)[1:]}, esperado {stat.filemode(mode)[1:]}")
    if size is not None and m.size != size:
        raise KO(f"{name}: tamanho {m.size} bytes, esperado {size}")
    if when and hm(m.mtime)[:4] != when:
        mo, d, h, mi = hm(m.mtime)
        raise KO(f"{name}: data {d:02d}/{mo:02d} {h:02d}:{mi:02d}, esperado 01/06 {when[2]:02d}:{when[3]:02d}")


def s00_ex01(ex):
    need(ex, "testShell00.tar")
    with tarfile.open(os.path.join(ex, "testShell00.tar")) as t:
        ms = {m.name.rstrip("/"): m for m in t.getmembers()}
    if "testShell00" not in ms:
        raise KO("o .tar não contém o arquivo testShell00")
    check_member(ms["testShell00"], "testShell00", "-", 0o455, 40, (6, 1, 23, 42))


def s00_ex02(ex):
    need(ex, "exo2.tar")
    with tarfile.open(os.path.join(ex, "exo2.tar")) as t:
        ms = {m.name.rstrip("/").removeprefix("./"): m for m in t.getmembers()}
    for n in ["test0", "test1", "test2", "test3", "test4", "test5", "test6"]:
        if n not in ms:
            raise KO(f"o .tar não contém {n}")
    check_member(ms["test0"], "test0", "d", 0o715, None, (6, 1, 20, 47))
    check_member(ms["test1"], "test1", "-", 0o714, 4, (6, 1, 21, 46))
    check_member(ms["test2"], "test2", "d", 0o504, None, (6, 1, 22, 45))
    a, b = ms["test3"], ms["test5"]
    hard = (b.islnk() and b.linkname.removeprefix("./") == "test3") or (a.islnk() and a.linkname.removeprefix("./") == "test5")
    if not hard:
        raise KO("test3 e test5 precisam ser hard links um do outro (ln)")
    real = a if not a.islnk() else b
    check_member(real, "test3/test5", "-", 0o404, 1, (6, 1, 23, 44))
    check_member(ms["test4"], "test4", "-", 0o641, 2, (6, 1, 23, 43))
    s6 = ms["test6"]
    if not s6.issym() or s6.linkname.rstrip("/") != "test0":
        raise KO("test6 precisa ser um link simbólico para test0 (ln -s)")
    if hm(s6.mtime) != (6, 1, 22, 20):
        raise KO("test6: data do link errada (use touch -h -t ...)")


def s00_ex03(ex):
    need(ex, "id_rsa_pub")
    c = read(os.path.join(ex, "id_rsa_pub"))
    for f in os.listdir(ex):
        p = os.path.join(ex, f)
        if os.path.isfile(p) and "PRIVATE KEY" in read(p, "rb").decode(errors="ignore"):
            raise KO(f"PERIGO: '{f}' é uma chave PRIVADA. Tire ela do repositório agora!")
    if not c.startswith("ssh-") or c.strip().count("\n"):
        raise KO("id_rsa_pub deve ser uma única linha começando com ssh-... (copie o ~/.ssh/id_rsa.pub)")


def tmp_tree(base):
    for i, n in enumerate(["b_arq", "a_pasta", ".oculto", "c_arq", "d_pasta"]):
        p = os.path.join(base, n)
        os.mkdir(p) if "pasta" in n else open(p, "w").close()
        os.utime(p, (1000000000 + i * 1000, 1000000000 + i * 1000))


def s00_ex04(ex):
    need(ex, "midLS")
    cmd = read(os.path.join(ex, "midLS")).strip()
    with tempfile.TemporaryDirectory() as d:
        tmp_tree(d)
        _, exp, _ = sh("ls -mtp", cwd=d)
        _, got, err = sh(cmd, cwd=d)
    same(got, exp)


def mkrepo(d, n=7):
    sh("git init -q . && git config user.email t@t && git config user.name t", cwd=d)
    for i in range(n):
        open(os.path.join(d, f"f{i}"), "w").write(str(i))
        sh(f"git add . && git commit -qm c{i}", cwd=d)


def s00_ex05(ex):
    need(ex, "git_commit.sh")
    with tempfile.TemporaryDirectory() as d:
        mkrepo(d)
        _, exp, _ = sh("git log -5 --format=%H", cwd=d)
        _, got, _ = sh(["bash", os.path.join(ex, "git_commit.sh")], cwd=d)
    same(got, exp)


def s00_ex06(ex):
    need(ex, "git_ignore.sh")
    with tempfile.TemporaryDirectory() as d:
        mkrepo(d, 2)
        open(os.path.join(d, ".gitignore"), "w").write("*.o\n*~\n.DS_Store\n")
        sh("git add .gitignore && git commit -qm ig", cwd=d)
        for f in ["main.o", "mywork.c~", ".DS_Store", "normal.c"]:
            open(os.path.join(d, f), "w").write("x")
        _, exp, _ = sh("git ls-files --others --ignored --exclude-standard", cwd=d)
        _, got, _ = sh(["bash", os.path.join(ex, "git_ignore.sh")], cwd=d)
    same("\n".join(sorted(got.split("\n"))), "\n".join(sorted(exp.split("\n"))))


def s00_ex07(ex):
    need(ex, "b")
    print(f"      {Y}aviso:{N} só confiro se o b existe. O sw.diff vem junto com o subject na intra; teste com: patch a sw.diff -o b")


def s00_ex08(ex):
    need(ex, "clean")
    cmd = read(os.path.join(ex, "clean")).strip()
    if re.search(r";|&&|\|\|", cmd) or cmd.count("\n"):
        raise KO("só um comando é permitido: nada de ; && || ou várias linhas")
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, "sub"))
        bad = ["a~", "#b#", "sub/c~", "sub/#d#"]
        good = ["e#", "#f", "g.c", "sub/h", "i~x"]
        for f in bad + good:
            open(os.path.join(d, f), "w").close()
        _, out, _ = sh(cmd, cwd=d)
        for f in bad:
            if os.path.exists(os.path.join(d, f)):
                raise KO(f"o arquivo '{f}' devia ter sido apagado")
            if os.path.basename(f) not in out:
                raise KO(f"o arquivo '{f}' devia aparecer na saída antes de ser apagado")
        for f in good:
            if not os.path.exists(os.path.join(d, f)):
                raise KO(f"o arquivo '{f}' NÃO devia ter sido apagado")


def s00_ex09(ex):
    need(ex, "ft_magic")
    if not shutil.which("file"):
        raise KO("comando 'file' não instalado neste computador")
    with tempfile.TemporaryDirectory() as d:
        y, n = os.path.join(d, "sim"), os.path.join(d, "nao")
        open(y, "wb").write(b"x" * 41 + b"42" + b"resto")
        open(n, "wb").write(b"x" * 50)
        _, a, e1 = sh(["file", "-m", os.path.join(ex, "ft_magic"), y])
        _, b, _ = sh(["file", "-m", os.path.join(ex, "ft_magic"), n])
    if "42 file" not in a:
        raise KO(f"um arquivo com \"42\" no 42º byte devia ser detectado como '42 file'\n      saída do file: {a.strip() or e1.strip()}")
    if "42 file" in b:
        raise KO("um arquivo SEM \"42\" no 42º byte também foi detectado como 42 file")


# ------------------------------------------------------------------ SHELL 01
def run_script(ex, name, cwd=None, env=None):
    return sh(["bash", os.path.join(ex, name)], cwd=cwd, env=env)[1]


def s01_ex01(ex):
    need(ex, "print_groups.sh")
    for u in sorted({os.environ.get("USER") or sh("whoami")[1].strip(), "root"}):
        _, exp, _ = sh(f"id -Gn {u} | tr ' ' ',' | tr -d '\\n'")
        same(run_script(ex, "print_groups.sh", env={"FT_USER": u}), exp, f"saída com FT_USER={u}")


def s01_ex02(ex):
    need(ex, "find_sh.sh")
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "a/b"))
        for f in ["file1.sh", "a/file2.sh", "a/b/file3.sh", "nao.txt", "a/quase.shx", "a/.oculto.sh"]:
            open(os.path.join(d, f), "w").close()
        got = run_script(ex, "find_sh.sh", cwd=d)
    exp = ["file1", "file2", "file3", ".oculto"]
    g = got.split("\n")
    if g[-1] != "":
        raise KO("cada nome deve terminar com quebra de linha")
    same("\n".join(sorted(g[:-1])) + "\n", "\n".join(sorted(exp)) + "\n", "nomes (ordem não importa)")


def s01_ex03(ex):
    need(ex, "count_files.sh")
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "a/b"))
        for f in ["1", "2", "a/3", "a/b/4", ".5"]:
            open(os.path.join(d, f), "w").close()
        os.symlink("1", os.path.join(d, "link"))
        got = run_script(ex, "count_files.sh", cwd=d)
    if got.strip() != "8" or not got.endswith("\n"):
        raise KO(f"esperado 8 (5 arquivos regulares + 3 pastas contando o '.'), recebido: {show(got).strip()}")


def s01_ex04(ex):
    need(ex, "MAC.sh")
    got = run_script(ex, "MAC.sh")
    macs = set()
    for i in os.listdir("/sys/class/net"):
        try:
            a = read(f"/sys/class/net/{i}/address").strip()
            if a and a != "00:00:00:00:00:00":
                macs.add(a)
        except OSError:
            pass
    lines = got.split("\n")
    if lines[-1] != "":
        raise KO("cada endereço deve terminar com quebra de linha")
    g = set(l.strip().lower() for l in lines[:-1])
    if not g or any(not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", x) for x in g):
        raise KO(f"a saída deve ter só endereços MAC, um por linha. Recebido:\n{indent(show(got))}")
    if not macs <= g:
        print(f"      {Y}aviso:{N} esperado também {', '.join(sorted(macs - g))}")


def s01_ex05(ex):
    name = "\"\\?$*'MaRViN'*$?\\\""
    need(ex, name)
    same(read(os.path.join(ex, name)), "42", "conteúdo")


def s01_ex06(ex):
    need(ex, "skip.sh")
    with tempfile.TemporaryDirectory() as d:
        for f in "abcdefg":
            open(os.path.join(d, f), "w").close()
        _, exp, _ = sh("ls -l | awk 'NR%2==1'", cwd=d)
        got = run_script(ex, "skip.sh", cwd=d)
    same(got, exp)


R_REF = ("cat /etc/passwd | grep -v '^#' | awk 'NR%2==0' | cut -d: -f1 | rev | sort -r | "
         "sed -n \"${FT_LINE1},${FT_LINE2}p\" | paste -sd, - | sed 's/,/, /g' | sed 's/$/./' | tr -d '\\n'")


def s01_ex07(ex):
    need(ex, "r_dwssap.sh")
    for a, b in [(2, 5), (1, 3), (3, 3)]:
        env = {"FT_LINE1": str(a), "FT_LINE2": str(b)}
        _, exp, _ = sh(R_REF, env=env)
        same(run_script(ex, "r_dwssap.sh", env=env), exp, f"saída com FT_LINE1={a} FT_LINE2={b}")


def to_b(s, base):
    n = 0
    for c in s:
        n = n * len(base) + base.index(c)
    return n


def from_b(n, base):
    if n == 0:
        return base[0]
    o = ""
    while n:
        o = base[n % len(base)] + o
        n //= len(base)
    return o


def s01_ex08(ex):
    need(ex, "add_chelou.sh")
    b1, b2, b3 = "'\\\"?!", "mrdoc", "gtaio luSnemf"
    cases = ["\\'?\"\\\"'\\", "\\\"\\\"!\\\"\\\"!\\\"\\\"!\\\"\\\"!\\\"\\\"!\\\"\\\""]
    pairs = [(cases[0], "rcrdmddd"), (cases[1], "dcrcmcmooododmrrrmorcmcrmomo")]
    rnd = random.Random(42)
    for _ in range(3):
        pairs.append(("".join(rnd.choice(b1) for _ in range(6)), "".join(rnd.choice(b2) for _ in range(5))))
    for x, y in pairs:
        exp = from_b(to_b(x, b1) + to_b(y, b2), b3)
        got = run_script(ex, "add_chelou.sh", env={"FT_NBR1": x, "FT_NBR2": y})
        if got.rstrip("\n") != exp:
            raise KO(f"com FT_NBR1={x} FT_NBR2={y}\n      esperado: {exp}\n      recebido: {got.rstrip(chr(10))}")


# ------------------------------------------------------------------ C
def comb(n):
    from itertools import combinations
    return ", ".join("".join(c) for c in combinations("0123456789", n))


C00 = {
    "ex00": ("ft_putchar.c", "void ft_putchar(char c);", 'ft_putchar(\'a\');ft_putchar(\'Z\');ft_putchar(\'\\n\');', "aZ\n"),
    "ex01": ("ft_print_alphabet.c", "void ft_print_alphabet(void);", "ft_print_alphabet();", "abcdefghijklmnopqrstuvwxyz"),
    "ex02": ("ft_print_reverse_alphabet.c", "void ft_print_reverse_alphabet(void);", "ft_print_reverse_alphabet();", "zyxwvutsrqponmlkjihgfedcba"),
    "ex03": ("ft_print_numbers.c", "void ft_print_numbers(void);", "ft_print_numbers();", "0123456789"),
    "ex04": ("ft_is_negative.c", "void ft_is_negative(int n);", "ft_is_negative(-1);ft_is_negative(0);ft_is_negative(42);ft_is_negative(-2147483648);ft_is_negative(2147483647);", "NPPNP"),
    "ex05": ("ft_print_comb.c", "void ft_print_comb(void);", "ft_print_comb();", comb(3)),
    "ex06": ("ft_print_comb2.c", "void ft_print_comb2(void);", "ft_print_comb2();",
             ", ".join(f"{a:02d} {b:02d}" for a in range(100) for b in range(a + 1, 100))),
    "ex07": ("ft_putnbr.c", "void ft_putnbr(int nb);",
             'int t[]={0,42,-42,7,-7,100,2147483647,-2147483648};for(int i=0;i<8;i++){ft_putnbr(t[i]);write(1,"\\n",1);}',
             "0\n42\n-42\n7\n-7\n100\n2147483647\n-2147483648\n"),
    "ex08": ("ft_print_combn.c", "void ft_print_combn(int n);",
             'for(int i=1;i<10;i++){ft_print_combn(i);write(1,"\\n",1);}', "".join(comb(i) + "\n" for i in range(1, 10))),
}
C01 = {
    "ex00": ("ft_ft.c", "void ft_ft(int *nbr);", 'int n=0;ft_ft(&n);printf("%d",n);', "42"),
    "ex01": ("ft_ultimate_ft.c", "void ft_ultimate_ft(int *********nbr);",
             'int n=0;int *a=&n;int **b=&a;int ***c=&b;int ****d=&c;int *****e=&d;int ******f=&e;int *******g=&f;int ********h=&g;ft_ultimate_ft(&h);printf("%d",n);', "42"),
    "ex02": ("ft_swap.c", "void ft_swap(int *a, int *b);", 'int a=1,b=-2;ft_swap(&a,&b);printf("%d %d",a,b);', "-2 1"),
    "ex03": ("ft_div_mod.c", "void ft_div_mod(int a, int b, int *div, int *mod);",
             'int d,m;ft_div_mod(42,5,&d,&m);printf("%d %d|",d,m);ft_div_mod(-7,2,&d,&m);printf("%d %d",d,m);', "8 2|-3 -1"),
    "ex04": ("ft_ultimate_div_mod.c", "void ft_ultimate_div_mod(int *a, int *b);",
             'int a=42,b=5;ft_ultimate_div_mod(&a,&b);printf("%d %d",a,b);', "8 2"),
    "ex05": ("ft_putstr.c", "void ft_putstr(char *str);", 'ft_putstr("Ola, Piscina!");ft_putstr("");ft_putstr("\\n");', "Ola, Piscina!\n"),
    "ex06": ("ft_strlen.c", "int ft_strlen(char *str);", 'printf("%d %d %d",ft_strlen("42SP"),ft_strlen(""),ft_strlen("ab cd"));', "4 0 5"),
    "ex07": ("ft_rev_int_tab.c", "void ft_rev_int_tab(int *tab, int size);",
             'int t[]={1,2,3,4,5};ft_rev_int_tab(t,5);for(int i=0;i<5;i++)printf("%d ",t[i]);int u[]={1,2};ft_rev_int_tab(u,2);printf("|%d %d",u[0],u[1]);', "5 4 3 2 1 |2 1"),
    "ex08": ("ft_sort_int_tab.c", "void ft_sort_int_tab(int *tab, int size);",
             'int t[]={5,-1,3,3,0,-2147483648,2147483647};ft_sort_int_tab(t,7);for(int i=0;i<7;i++)printf("%d ",t[i]);', "-2147483648 -1 0 3 3 5 2147483647 "),
}
ALLOWED = {"C00": {"write"}, "C01": {"write"}}


def c_test(mod, ex, spec):
    fname, proto, body, exp = spec
    need(ex, fname)
    src = os.path.join(ex, fname)
    code = read(src)
    if re.search(r"\bmain\s*\(", code):
        raise KO(f"{fname} não pode ter main(); entregue só a função")
    if re.search(r"\bfor\s*\(", code):
        raise KO("for não é permitido pela Norma (use while)")
    if shutil.which("norminette"):
        _, out, _ = sh(["norminette", src])
        if "Error" in out:
            raise KO("norminette reclamou:\n" + indent(out.strip()))
    with tempfile.TemporaryDirectory() as d:
        obj = os.path.join(d, "f.o")
        rc, _, err = sh(["cc", "-Wall", "-Wextra", "-Werror", "-c", src, "-o", obj])
        if rc:
            raise KO("não compila com cc -Wall -Wextra -Werror:\n" + indent(err.strip()))
        _, syms, _ = sh(["nm", "-u", obj])
        used = {l.split()[-1] for l in syms.split("\n") if l.strip()}
        bad = {s for s in used if not s.startswith("_") and s not in ALLOWED[mod] and s not in ("ft_putchar",)}
        if bad:
            raise KO(f"usa função não autorizada: {', '.join(sorted(bad))}")
        main = os.path.join(d, "main.c")
        open(main, "w").write("#include <unistd.h>\n#include <stdio.h>\n" + proto + "\nint main(void){" + body + "fflush(stdout);return 0;}\n")
        exe = os.path.join(d, "t")
        rc, _, err = sh(["cc", "-w", main, obj, "-o", exe])
        if rc:
            raise KO("não liga com o main de teste (o nome ou o protótipo da função está igual ao do subject?):\n" + indent(err.strip()))
        rc, got, _ = sh([exe])
        if rc < 0 or rc > 128:
            raise KO("o programa travou (segmentation fault?)")
    same(got, exp)


# ------------------------------------------------------------------ runner
MODS = {
    "shell00": [("ex00", s00_ex00), ("ex01", s00_ex01), ("ex02", s00_ex02), ("ex03", s00_ex03), ("ex04", s00_ex04),
                ("ex05", s00_ex05), ("ex06", s00_ex06), ("ex07", s00_ex07), ("ex08", s00_ex08), ("ex09", s00_ex09)],
    "shell01": [("ex01", s01_ex01), ("ex02", s01_ex02), ("ex03", s01_ex03), ("ex04", s01_ex04), ("ex05", s01_ex05),
                ("ex06", s01_ex06), ("ex07", s01_ex07), ("ex08", s01_ex08)],
    "c00": [(k, (lambda e, s=v: c_test("C00", e, s))) for k, v in C00.items()],
    "c01": [(k, (lambda e, s=v: c_test("C01", e, s))) for k, v in C01.items()],
}


def run(mod, root):
    base = find_dir(root, mod)
    print(f"\n{B}══ {mod.upper()} ══{N}")
    if not base:
        print(f"  {R}pasta '{mod}' não encontrada dentro de {root}{N}")
        return
    print(f"  {D}{base}{N}")
    ok, stop = [], None
    for name, fn in MODS[mod]:
        ex = os.path.join(base, name)
        try:
            extra = fn(ex)
            print(f"  {G}✔ {name}  OK{N}")
            ok.append(name)
            if os.path.isdir(ex):
                sobra = [f for f in os.listdir(ex) if not f.startswith(".")]
        except KO as e:
            print(f"  {R}✘ {name}  KO{N}  {e}")
            if stop is None:
                stop = name
        except Exception as e:
            print(f"  {R}✘ {name}  KO{N}  erro inesperado: {e}")
            if stop is None:
                stop = name
    total = len(MODS[mod])
    seq = 0
    for name, _ in MODS[mod]:
        if name in ok:
            seq += 1
        else:
            break
    print(f"\n  {B}{len(ok)}/{total} exercícios certos{N}")
    print(f"  {D}Na 42, a Moulinette para no primeiro erro: aqui ela contaria até o {seq} certo(s) em sequência.{N}")


def main():
    args, root = [], None
    for a in sys.argv[1:]:
        if a.lower() not in MODS and a.lower() != "all" and os.path.isdir(a):
            root = os.path.abspath(a)
        else:
            args.append(a.lower())
    if root is None:
        rc, top, _ = sh("git rev-parse --show-toplevel")
        root = top.strip() if rc == 0 and top.strip() else os.getcwd()
    if not args or args[0] not in list(MODS) + ["all"]:
        print("uso: python3 moulinette.py shell00 | shell01 | c00 | c01 | all")
        print("rode de dentro do seu repositório (ex.: /workspaces/Piscina)")
        sys.exit(1)
    if not shutil.which("norminette") and any(a in ("c00", "c01", "all") for a in args):
        print(f"{Y}aviso: norminette não instalada (pip install norminette). Vou pular a checagem da Norma.{N}")
    for m in (list(MODS) if args[0] == "all" else args):
        run(m, root)
    print()


if __name__ == "__main__":
    main()
