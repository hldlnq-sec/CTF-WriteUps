---
tags:
  - infosec
  - learning
  - linux
  - networks
  - ctf
  - misc
difficult: easy
platform: BSUIR CTF
Start Date: 19.12.2026
End Date: 19.12.2026
Status: Solve
flag: DataCity{th3_m05T_4b5urd_t45k_5h311_pr0t3cT}
official write-up: https://kotru21.github.io/ctf-writeups/read/arkada-misc/Absurd%20shell%20protect/WRITEUP.md/
---
---

## 1. Условие и первая зацепка

Карточка таска содержала цитату от Джокера:

> [!note]+ Послание от Джокера
> *"Вместо того, чтобы пытаться понять глухонемого, придумайте новый язык вместе с ним, и дело пойдет быстрее. Ведь вас теперь двое». Но что делать, если язык меняется каждые 30 секунд?"*

Таймером жизни стенда был ограничен ~60 минутами.
Из цитаты сразу следовало: нас ждёт некий «shell», который говорит на своём языке, и этот язык **меняется каждые 30 секунд**.

---

## 2. Шаг 0: банальное — подключиться

Первый провал был чисто бытовым: на Windows в PowerShell нет `nc`:

```
nc : The term 'nc' is not recognized as the name of a cmdlet...
```

**Мера:** написали минимальный клиент на Python (`socket`), который позже стал основой всех остальных скриптов:

```python
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("task.bsuirctf.by", 22470))
s.settimeout(3)
print(s.recv(4096).decode())
s.sendall(b"help\n"); time.sleep(1)
print(s.recv(4096).decode())`
```

Первый вывод сервера:

```bash
tick=59923198 left=20 
> 
nsmr
>
```

**Наблюдения:**

- `tick` — номер «эпохи языка», `left` — секунды до её смены (30-секундный цикл, как и обещал Джокер);
- на нашу команду `help` сервер ответил `nsmr` — словом той же длины из других букв. Похоже на **подстановочный шифр** (simple substitution).

---

## 3. Гипотеза №1: «сервер переводит наши команды на свой язык» (ПРОВАЛ)

Логика была такой: раз сервер на `help` ответил `nsmr`, значит `nsmr` — это «help по-ихнему», и если отправить `nsmr`, сервер нас поймёт и выполнит help.

**Проверка:** отправили `nsmr`, затем `ls`, `cat flag.txt`, `id`, `env`… **Результат:** сервер на любой ввод отвечал строкой той же длины с теми же разделителями — то есть просто **шифровал наш ввод** и возвращал его. Никакого выполнения команд.

```bash
>>> 'ls'        -> raw: 'wk'      (это E('ls'), а не вывод ls)
>>> 'cat flag'  -> raw: 'ewom'    (это E('cat flag'))
```

Гипотеза отвергнута: сервер — «глухонемой» в чистом виде: он глух к нашим командам и нем на нашем языке.

---

## 4. Шаг 2: chosen-plaintext атака — получаем ключ

Раз сервер — шифровальная машина, ключ надо вытащить. Классика: **chosen-plaintext**. Отправляем строку из всех 26 букв — сервер вернёт её зашифрованной, и мы получим полную таблицу подстановки за **один запрос**:

```bash
>>> abcdefghijklmnopqrstuvwxyz
<<< tdiycbuxjrszkmagefvhqonplw
a:t b:d c:i d:y e:c f:b g:u h:x i:j j:r k:s l:z m:k n:m o:a p:g q:e r:f s:v t:h q:u ...
```
 
Ключ подтверждался перекрёстно: `E(help)` совпадало с тем, что сервер отвечал на `help` в том же тике. Также выяснили, что **не-буквы (пробел, `.`, `/`, `-`, `*`, `:`) не шифруются**.

Казалось, дальше тривиально: шифруем `ls` → отправляем → читаем вывод. Но…

---

## 5. Гипотеза №2: «отправить команду, зашифрованную текущим ключом E(cmd)» (ПРОВАЛ)

Отправили `E(ls)`, `E(cat flag.txt)`, `E(id)` и т.д. Сервер ответил на них… **ещё одним применением шифра**:

```bash
>>>отправили 'zv'  (=E('ls'))   -> получили 'zv'...
```

точнее, получили `E(E(ls))`. Дешифровка ответа давала ровно то, что мы отправили. То есть сервер не распознавал `E(cmd)` как команду. Тупик №2.

---

## 6. Гипотеза №3: «язык надо установить/договориться» (ПРОВАЛ, ~100 вариантов)

Уцепились за фразу «придумайте новый язык **вместе с ним**». Развили бурную деятельность: перебрали около сотни форматов «установки языка»:

```bash
abcdefghijklmnopqrstuvwxyz (просто алфавит)
zyxwvutsrqponmlkjihgfedcba (обратный)
key <alpha> / key=<alpha> / KEY=<alpha>
set key / SET KEY / set alphabet / SET ALPHABET
lang / language / cipher / CIPHER / substitution / map / translate
use / new / define / DEFINE / setup / SETUP / init / INIT / start / begin load / import / config / configure / my|our|shared language|cipher|key|alphabet ...
```

**Результат:** всё без исключения возвращало `E(ввод)`. Любопытный побочный факт: отправка заглавными (`SET KEY ...`) возвращала ответ, где заглавные буквы тоже были заменены (`QZI FXVNFYZI ...`) — это потом окажется важным. Поведение сервера не менялось ни разу. Тупик №3.

---

## 7. Гипотеза №4: «ключ меняется предсказуемо — предугадаем следующий» (ПРОВАЛ)

По мотивам идеи «таблица сдвигов постоянно сдвигает вперёд»: сняли несколько ключей на соседних тиках и сравнили.

```bash
tick=59923279: qktohrcnpyisavguxzjfelbwdm
tick=59923280: wvscobzgdxljneiumktarhyqfp
tick=59923281: kjxnbimsgypdoactwhuvlqfzre
Сдвиги позиций между тиками: [7, 9, 23, 10, 19, 5, 19, 17, 4, ...] — все разные
```

**Вывод:** перестановки генерируются случайно (или от seed'а тика), никакого циклического сдвига нет. Предсказать следующий ключ нельзя — можно только **успевать жить внутри текущего тика** (30 секунд). Тупик №4, но с полезным побочным выводом о тайминге.

---

## 8. Работа над ошибками: наш собственный детектор «эха»

Отдельный провал был на нашей стороне: скрипт помечал ответ как «ИЗМЕНИЛСЯ!», сравнивая его с **открытым текстом** команды. Но сервер всегда возвращает `E(ввод)`, который никогда не равен вводу, — поэтому «сенсационные» `[!!!]` в логах были ложными срабатываниями. После починки проверки картина стала кристальной:

> **Единственная модель, не противоречащая всем логам: сервер вычисляет `E(ввод)` посимвольно (с сохранением регистра) и возвращает результат. Больше ничего.**

---

## 9. ПРОЗРЕНИЕ: гипотеза №5 — «сервер выполняет E(ввод); значит, слать надо D(cmd)»

Если сервер интерпретирует как команду именно **зашифрованный вид ввода**, то чтобы он увидел `ls`, мы должны отправить **прообраз**: `D(ls)` — такую строку, что `E(D(ls)) = ls`. «Придумать новый язык вместе с ним» = говорить на языке **обратной подстановки**. «Вас теперь двое» = каждое сообщение проходит два преобразования: наше `D` и серверное `E`.

Проверка сходится со всеми старыми логами:

- отправили `ls` → `E(ls)` не команда → эхо;
- отправили `E(ls)` → `E(E(ls))` не команда → эхо;
- `D(...)` мы до этого момента **не отправляли ни разу**.

Эксперимент (всё внутри одного тика, ключ свежий):


```bash
key = dqkrtzpxglyfwiusomcvejhnba
>>> отправляю D('ls') = 'jp'
--- dec ---
flag.txt
readme.txt
shot
```

**SHELL ЗАРАБОТАЛ.** Далее тем же способом:

```bash
D('ls -la')  -> -r--r--r-- 1 root root 27 ... flag.txt
                -r-- r--r-- 1 root root 11 ... readme.txt                                   dr-xr-xr-x 2 root root 4096 ... shot
D('pwd')     -> /home/ctf
D('id')      -> uid=1000(ctf) gid=1000(ctf) groups=1000(ctf)
D('env')     -> PWD=/home/ctf  TERM=dumb  PATH=/usr/bin:/bin ...
```

(Заодно разгадали курьёз `env`: имена переменных в выводе приходят зашифрованными заглавными — `SHR=`, `XUWT=`, `SDVX=` — это `PWD`, `HOME`, `PATH`, прогнанные через ту же подстановку с сохранением регистра. Ещё одно подтверждение модели.)

---

## 10. Ошибка регистра: «RataKity» вместо «DataCity»

Первый же `cat flag.txt` дал:

```bash
raw: RdvdKgvb{m34rw3_1c_4_f14m}
dec: RataKity{r34dm3_1s_4_l14r}   <- наша первая дешифровка
```

Выглядело как флаг, но префикс «RataKity» смутил. Причина ошибки: наш `dec()` заменял только строчные буквы, а сервер шифрует **с сохранением регистра** (заглавная `D` → заглавная `R` и т.д.). После починки:

```bash
dec: DataCity{r34dm3_1s_4_l14r}
```

То есть `DataCity{readme_is_a_liar}` («readme — лжец»). Содержимое флага — издёвка-указатель, а не флаг: 27 байт ровно с учётом перевода строки, всё сходится.

---

## 11. Декoи и настоящий флаг

- **`flag.txt`** → `DataCity{r34dm3_1s_4_l14r}` — **декой** с посланием «readme is a liar».
- **`readme.txt`** (11 байт) → `empty note` — и это **ложь** (заметка не пустая, она лежит; а по посланию из flag.txt — readme и есть лжец). Цепочка издёвок в духе Джокера.
- **`shot/flag.jpg`** (213 183 байта) → настоящее место флага.

Скачать бинарник через «глухонемой» канал напрямую (`cat`) нельзя — байты старше 127 исказятся. **Мера:** кодирование на стороне сервера:

```bash
D('base64 -w0 shot/flag.jpg') -> 284 244 символа base64, прогнанных через E
```

Локально: `D()` по таблице тика → `base64.b64decode` → валидный JPEG (`ffd8ffe0`), 213 183 байта, совпадает с размером из `ls -la`. `strings` по файлу дал только JPEG-шум (ICC_PROFILE и мусор) — значит, флаг не в метаданных.

Открываем картинку глазами — и вот он, поверх рендера из кубиков:

```bash
DataCity{th3_m05T_4b5urd_t45k_5h311_pr0t3cT}
```

(`th3_m05T_4b5urd_t45k_5h311_pr0t3cT` = «the most absurd task shell protect» — лейт-кодированное название таска.)

**Флаг сдан.** ✅

---

## 12. Финальный solver (итоговая версия)

```python
import socket, time, re, base64

HOST, PORT = "task.bsuirctf.by", 22470
ALPHA = "abcdefghijklmnopqrstuvwxyz"

class Conn:
    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.s.connect((HOST, PORT)); self.s.settimeout(1.5)
        self.tick = self.left = None; self.rev = {}
        self.read(); self.refresh_key()
		
    def read(self):
        data = b""
        try:
            while True:
                chunk = self.s.recv(65536)
                if not chunk: break
                data += chunk
                if data.rstrip().endswith(b">"): break
        except socket.timeout: pass
        text = data.decode("utf-8", "replace")
        m = re.search(r"tick=(\d+) left=(\d+)", text)
        if m: self.tick, self.left = map(int, m.groups())
        return text
		
    def refresh_key(self):                      # chosen-plaintext: ключ тика
        self.s.sendall((ALPHA + "\n").encode()); time.sleep(0.2)
        cipher = "".join(ch for ch in self.read() if ch in ALPHA)[-26:]
        self.rev = {c: a for a, c in zip(ALPHA, cipher)}
		
    def dec(self, text):                        # D() с сохранением регистра
        out = []
        for ch in text:
            if ch.isascii() and ch.isalpha():
                d = self.rev.get(ch.lower(), ch.lower())
                out.append(d.upper() if ch.isupper() else d)
            else: out.append(ch)
        return "".join(out)
		
    def run(self, cmd):                         # говорим на "новом языке": шлём D(cmd)
        if self.left is not None and self.left <= 5: self.refresh_key()
        self.s.sendall(("".join(self.rev.get(c, c) for c in cmd) + "\n").encode())
        time.sleep(0.3)
        raw = self.read()
        m = re.search(r"tick=(\d+)", raw)
        if m and int(m.group(1)) != self.tick:  # язык сменился — повторить
            self.refresh_key(); return self.run(cmd)
        lines = [l for l in raw.splitlines()
                 if l.strip() and not l.startswith("tick=") and l.strip() != ">"]
        return self.dec("\n".join(lines))
	
c = Conn()
print(c.run("ls -la"))
print(c.run("cat flag.txt"))                   # декой
print(c.run("cat readme.txt"))                 # ложь
b64 = c.run("base64 -w0 shot/flag.jpg").replace("\n", "")
open("flag.jpg", "wb").write(base64.b64decode(b64))   # флаг на картинке
```