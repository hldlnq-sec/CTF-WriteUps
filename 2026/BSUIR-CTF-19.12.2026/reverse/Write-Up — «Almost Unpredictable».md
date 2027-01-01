---
tags:
  - crypto
  - infosec
  - ctf
  - reverce
  - misc
difficult: easy
platform: BSUIR CTF
Start Date: 19.12.2026
End Date: 19.12.2026
Status: Solve
flag: DataCity{Wh4t_4b0ut_th3_3Nd_0f_N0N_d3t3rm1N15m}
official write-up: https://kotru21.github.io/ctf-writeups/read/iron-heart-reverse/Almost%20Unpredictable/WRITEUP.md/
---
---

**Окружение решения:** 
Windows Sandbox, Windows PowerShell 5.1 (`WDAGUtilityAccount`)

**SHA256 исходного файла:** `2D7C7C5381FCBADF1B012A32B1FBA1CFFC39A496AFDA4DCB1B647A76E4757809

---

## 1. Условие задачи

Терминал кассы печатает одну продажу дважды: копия продавца (`merchant`) остаётся в кассе, чек покупателя (`receipt`) уходит клиенту; под чеком — QR с JSON той же продажи. Требования:

1. Номер продажи зависит от того, что пробили (дата / товар / количество).
2. Повтор той же продажи не должен выпускать новый номер.
3. В исходном скрипте копии одного прогона **не сходятся**, а следующий прогон печатает другое число.
4. Акция: «сегодня» 30-11-2026. Кто в этот день починит сходжение `merchant` и `receipt` — получает флаг.
5. Запускать в изолированной среде, Windows PowerShell 5.1.

Диалог у кассы (подсказки): 
«- Дайте **1** флаг,
-С собой или на месте?
-Заверните, пожалуйста!».

---

## 2. Архитектура jobcard.ps1 (постатейный анализ)

| Блок | Назначение |
|---|---|
| `param(When, Item, Qty)` + валидация | дата `dd-mm-yyyy` (дефолт 30-11-2026), товар из `$counter` (20 позиций, включая `flag`), qty 1–99 |
| Оформительские функции (`Write-DeskBanner`, `Write-Field`, `Format-Money`, `Get-Rule`, `Write-SlipFoot`…) | косметика чека; на логику не влияют |
| `Get-ListCents`, `ConvertTo-Sku`, `Get-TenderName`, `Resolve-Till`, `Get-ClerkInitials` | детерминированные производные товара/qty (цена 5.90, `SKU-86490`, касса T3, продавец NH) |
| `Get-SecureRandom` | **ядро бага**: криптостойкий ГСЧ (`RandomNumberGenerator`), параметр `-SetSeed` обнуляется (`$SetSeed -bxor $SetSeed`) и игнорируется |
| Hash-lock (`$imgK`, `$img`, SHA256 от текста функции) | целостность «магазинной копии модуля»: любая правка тела `Get-SecureRandom` → `Sale cancelled` |
| `Get-ItemMark`, `Get-SaleNudge` | детерминированный «нудж» символа от даты/товара/qty/индекса; `neutral = 1931` |
| `q_b2` + `$w4` (47 тройки сидов) + `m_91` | формирование 47-символьного номера; внутри `q_b2` — тождество-ловушка и мёртвая детерминированная ветка `else` |
| Основной путь (`$t/$r` тождество) | `$sheetA = m_91 $w4; $sheetB = m_91 $w4` — два **независимых** вызова (источник расхождения копий) |
| Подарочный блок (`flag` && `qty>1`) + `$bark` | 15 XOR-закодированных строк, случайный выбор через CSPRNG — приманка |
| `ConvertTo-SaleJson` + `Write-SaleQr` (C# `SaleQr.Grid`) | QR = JSON продажи; стандартный энкодер (RS, маски, penalty), стеганографии нет |
| Мусорные артефакты (`$blank='SO-0000'`, `$scrap`, `r_0c`, `$acc`, `$echo`, `Get-SpareNote`) | отвлекающие вычисления, результаты выбрасываются в `$null` |

### 2.1. Три механизма-ловушки

1. **Игнор сида.** `Get-SecureRandom` принимает `-SetSeed`, но обнуляет его и берёт байты из CSPRNG → номер случаен в каждом вызове и в каждом прогоне.
2. **Hash-lock.** SHA256(текст функции) XOR `0x5A` (`0x3C -bxor 0x66`) сверяется с `$img` → «починить модуль изнутри» нельзя.
3. **Алгебраическое тождество.** Проверки вида `((l*l)-(g*g)) -eq ((l-g)*(l+g))` истинны всегда; в `q_b2` это навсегда включает случайную ветку, а детерминированная `else` (`sink=19` → символ `'2'`) — мёртвый код.

### 2.2. Математика нуджа (почему акционный день «обнуляет» надбавку)

`Get-SaleNudge` даёт `delta = 0`, когда дата равна `30-11-2026` (`day0=30, mon0=11, year0=2026`), товар — `flag` (`Get-ItemMark 'flag' = 1931 = $neutral`), и `qty = 1` (нет qty-члена). Тогда номер = «сырой» базовый символ по строкам `$w4`.

---

## 3. Логика уязвимости (root cause)

Классическая CWE-330/CWE-337-конструкция: «безопасный» генератор, который **тихо отбрасывает сид**, при этом защищён integrity-проверкой от исправления. Название задачи «Almost Unpredictable» = «непредсказуемый почти»: сиды лежат прямо в `$w4`, детерминированный путь существует, но скрыт тождеством и недоступен через модуль. Ключевая подсказка автора — **имя параметра `-SetSeed`**: такого параметра у настоящего `Get-SecureRandom` (реальный командлет PowerShell 7.4+, без сида) нет, зато он есть у `Get-Random`, чьё поведение с сидом документировано как воспроизводимое. Следовательно, чинить нужно **не модуль, а место вызова**: заменить `Get-SecureRandom` на `Get-Random -SetSeed`.

---

## 4. Хронология попыток (все гипотезы и их проверки)

| № | Гипотеза / фикс | Полученная строка | Исход |
|---|---|---|---|
| 1 | Переключить `q_b2` на мёртвую ветку (`-eq`→`-ne`), qty=1 | 47 двоек | `DataCity{222…2}` и голый — **отклонены** |
| 2 | То же, но qty=2 (подарочный блок требует qty>1) | `2E2E…2` | **отклонён** |
| 3 | «Флаг в переменной flag» | переменной нет; `flag` — имя товара | гипотеза снята |
| 4 | «Флаг в `$bark`» | декодированы все 15 строк — киноцитаты о деньгах; найдена подсказка №6: *«One does not simply walk away with more than one flag»* → qty=1 | гипотеза снята, qty зафиксирован = 1 |
| 5 | «Флаг в QR» | QR = JSON той же продажи (`date/item/qty/merchant/receipt`), стеганографии нет; «пустой» QR на скриншоте — артефакт консольного рендера half-block/VT | гипотеза снята |
| 6 | Honour-seed через мёртвый early-return модуля (`Minimum+SetSeed` → `n3 = sA+sC`) | `.UkPB'aQUS/G+oLpTl5)K:Go;FcRc=eT3k-1"DDK;bKy2y0` | **отклонён** |
| 7 | Детерминировать через штатную функцию `q_a0` по `$w4` | `.S^idsP/3>B3K~CB,:,LqFfMQQ/$-jR|Nf:ymY[%D*&i!)?` (VERIFICATION: SUCCESS, но платформа не приняла) | **отклонён** |
| 8 | Стенд `probe.ps1`: 6 интерпретаций (Else/QA0/Sum/ModSpan/SysPerCall/SysSingle) | все строки сняты; ни одна не распознана как авторская | эмуляции `System.Random` признаны ненадёжными |
| 9 | **Решающий эксперимент:** `Get-Random -SetSeed 23 -Maximum 100` → `32` (совпало с доками MS), а `System.Random(23).Next(0,100)` → `74` | доказано: `Get-Random` ≠ `System.Random`; все эмуляции неверны | поворот к истинному фиксу |
| 10 | **Финальный фикс:** в `q_b2` четыре вызова → `Get-Random … -SetSeed …` | 47-символьный номер, снятый из реального прогона PS 5.1 | **ПРИНЯТ платформой** |

Отдельно проверялась целостность: `Compare-Object` оригинала и правки (меняются только 4 строки вызовов), отсутствие `Sale cancelled` (hash-lock пройден), `VERIFICATION: SUCCESS`, совпадение копий и стабильность перепечатки.

---

## 5. Финальное решение

### 5.1. Правка (4 строки в `q_b2`; тело `Get-SecureRandom` не тронуто)

```powershell
$n0 = Get-Random -Minimum $lo    -Maximum $hi   -SetSeed $sA
$n1 = Get-Random -Minimum $floor -Maximum $ceil -SetSeed $sB
$n2 = Get-Random -Minimum $lo    -Maximum $cap  -SetSeed $sC
$n3 = Get-Random -Minimum $n0    -Maximum $n1   -SetSeed $n2
```

Эффект: номер детерминирован (сиды из `$w4`), копии сходятся, перепечатка стабильна, зависимость от продажи сохранена через `Get-SaleNudge`; hash-lock не задет.

### 5.2. Снятие флага (без ручного набора)

```powershell
. .\jobcard.ps1 -When 30-11-2026 -Item flag -Qty 1
$sheetA.Length; $sheetA -ceq $sheetB; $sheetA
'DataCity{' + $sheetA + '}'
```

Либо автономно (Приложение B). Параметр qty=1 обоснован подсказкой `$bark[6]`.

---

## 6. Приманки и тупики (задокументированы, чтобы не наступать повторно)

- `$bark` (15 строк, реверс + XOR `0x37+3i`) — цитаты: «You came here to ask…», «Genius, billionaire, playboy, philanthropist.», «Where's the money, Lebowski?!» и др.; единственная полезная — №6 (ограничение qty=1).
- `$scrap`/`q_a0` по `$w0`: `^52 +H.DNpz(sBY; Y_Zegt+|{vIW14Cct*g~a<qI{eX%gn` — мусор с пробелами.
- `r_0c([byte[]](4,9,12,8,3,15), 7)` → `DOLPEI`; `$acc=5`, `$echo=12`, `Get-SpareNote 4 = 71` — выбрасываются.
- `$blank='SO-0000'` — намёк на формат, не флаг.
- QR — зеркало номера, не независимый канал.
- «Заверните, пожалуйста» = товар/чек заворачивают (customer copy уходит клиенту) + обёртка флага платформой; не шифр.
- Эмуляции PRNG на Python/`System.Random` дали расхождение с `Get-Random` (74 vs 32) — урок: ground truth снимать только в целевой среде.

---

## Приложение A. probe.ps1 (стенд ground-truth)

Сам извлекает `$w4`/`$w0`/`$bark` из `jobcard.ps1`, воспроизводит `Get-ItemMark`/`Get-SaleNudge`, печатает номера под интерпретациями `B-Else/B-QA0/B-Sum/B-ModSpan/B-SysPerCall/B-SysSingle` для qty=1 и qty=2, декодирует все 15 строк `$bark`, печатает `$scrap` и `r_0c` и контрольные константы (`rows=47`, `sink=19`, `ItemMark flag=1931`). Полный листинг использовался в работе; ключевая часть извлечения:

```powershell
$text = Get-Content .\jobcard.ps1 -Raw
$blk  = [regex]::Match($text, '(?s)\$w4\s*=\s*@\((.*?)\)\s*\$echo').Groups[1].Value
$w4   = [regex]::Matches($blk, '@\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)') |
        ForEach-Object { ,@([int]$_.Groups[1].Value,[int]$_.Groups[2].Value,[int]$_.Groups[3].Value) }
```

## Приложение B. Снятие флага через штатный Get-Random (финальная команда)

```powershell
$text = Get-Content .\jobcard.ps1 -Raw
$blk  = [regex]::Match($text, '(?s)\$w4\s*=\s*@\((.*?)\)\s*\$echo').Groups[1].Value
$w4   = [regex]::Matches($blk, '@\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)') |
        ForEach-Object { ,@([int]$_.Groups[1].Value,[int]$_.Groups[2].Value,[int]$_.Groups[3].Value) }
$sb = New-Object System.Text.StringBuilder
foreach ($r in $w4) {
    $n0 = Get-Random -Minimum 0 -Maximum 101 -SetSeed $r[0]
    $n1 = Get-Random -Minimum 200 -Maximum 2000000001 -SetSeed $r[1]
    $n2 = Get-Random -Minimum 0 -Maximum 2147483647 -SetSeed $r[2]
    $n3 = Get-Random -Minimum $n0 -Maximum $n1 -SetSeed $n2
    [void]$sb.Append([char](($n3 % 95) + 32))
}
$f = $sb.ToString(); "DataCity{$f}"
```

## Приложение C. Полная расшифровка `$bark`

0. You came here to ask, but you do not without respect. *(точно: «…but you do it without respect.»)*
1. I can do this for you. But remember: someday, and that day may never come, I will ask a favor in return.
2. You mistake my kindness for weakness. Never do that again.
3. I do not mind helping. I mind it being counted as your achievement.
4. You ask for a discount as if I owe you for shopping here.
5. Genius, billionaire, playboy, philanthropist.
6. **One does not simply walk away with more than one flag.** ← ключевая подсказка (qty=1)
7. Now that is a setup of setups.
8. It is not about the money. It is about how much of it.
9. You think I am rich? I am not just rich. I am indecently rich.
10. I need money. A lot of money.
11. I am going to make him an offer he cannot refuse.
12. So, how is the money?
13. Hard to believe, but I need the money.
14. Where's the money, Lebowski?!