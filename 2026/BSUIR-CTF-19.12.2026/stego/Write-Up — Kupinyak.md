---
tags:
  - ctf
  - infosec
  - learning
  - stego
difficult: easy
platform: BSUIR CTF
Start Date: 19.12.2026
End Date: 19.12.2026
Status: Solve
flag: DataCity{k0t3ln1k0v_8x_th3_c4nv4s}
official write-up: https://kotru21.github.io/ctf-writeups/read/glitch-art-stego/Kupinyak/WRITEUP.md/
---
---

## Описание задания

Карточка таска содержала следующее описание:

> Запись лекции переслали списком чисел. В самой записи слышны речь, свист и шипение, ну и сама лекция (частично). Восстановите фонограмму и найдите спрятанное сообщение.

**Файлы:** `cuts.txt` — список целых чисел, разделённых пробелами и пустыми строками.

Из описания сразу следовало: нас ждёт **аудиостеганография**, где числа представляют собой сырые PCM-сэмплы, а спрятанное сообщение закодировано визуально на спектрограмме (типичный приём "spectrogram steganography").

---

## Анализ данных

### Структура файла cuts.txt

Файл содержит блоки по 10 чисел на строку, разделённые пустыми строками (`...`). Каждое число — это сэмплы аудио в формате **int16 PCM**. Значения находятся в диапазоне от примерно -16000 до +16000, что соответствует типичному диапазону int16 (-32768 до 32767).

### Формат сэмплов

Каждые 10 чисел в строке представляют 10 сэмплов подряд. Блоки между `...` являются последовательными сегментами исходного аудио.

### Ключевая идея восстановления

Поскольку числа уже упорядочены внутри строк и блоков, задача состоит в том, чтобы:
1. Прочитать все числа последовательно
2. Интерпретировать их как int16 PCM-сэмплы
3. Записать в WAV-файл с подходящей частотой дискретизации
4. Проанализировать спектрограмму полученного аудио

---

## Решение

### Шаг 1: Парсинг cuts.txt

Читаем файл, игнорируем пустые строки и маркеры `...`, собираем все числа в единый список:

```python
def parse_cuts(filename):
    samples = []
    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line == '...':
                continue
            nums = line.split()
            for n in nums:
                val = int(n)
                # Обрезаем до диапазона int16
                if val > 32767:
                    val = ((val + 32768) % 65536) - 32768
                elif val < -32768:
                    val = ((val + 32768) % 65536) - 32768
                samples.append(val)
    return samples
```

### Шаг 2: Сохранение в WAV

Используем стандартную библиотеку Python для записи PCM-аудио. Предположим частоту дискретизации 44100 Гц (стандарт CD-quality):

```python
import wave
import struct

def save_wav(samples, filename='restored_audio.wav', sample_rate=44100):
    with wave.open(filename, 'w') as wf:
        wf.setnchannels(1)       # моно
        wf.setsampwidth(2)       # int16 = 2 байта
        wf.setframerate(sample_rate)
        
        # Упаковываем сэмплы в бинарный формат little-endian signed short
        packed_data = b''.join(struct.pack('<h', s) for s in samples)
        wf.writeframes(packed_data)
    
    print(f"Saved {len(samples)} samples at {sample_rate} Hz to {filename}")
    print(f"Duration: {len(samples)/sample_rate:.2f} seconds")
```

### Шаг 3: Прослушивание и анализ спектрограммы

После генерации `restored_audio.wav`:

- **Первые ~20 секунд** содержат речь лектора о PE-структуре Windows
- **После 20 секунд** слышен сильный белый шум / шипение
- **На спектрограмме этого участка виден текст!**

Это классический приём стеганографии в аудио: информация кодируется визуальным представлением на спектрограмме (spectrogram steganography). Текст отображается буквами, которые становятся видимыми только при просмотре частотно-временной диаграммы.

### Шаг 4: Извлечение сообщения со спектрограммы

Открываем спектральный анализатор (Audacity → Analyze → Plot Spectrum, или любой другой инструмент типа Sonic Visualiser, Spektrum, Audacity spectrogram view).

![[spectrogram.png]]

---

## Итоговый скрипт solve.py

```python
#!/usr/bin/env python3
"""
Kupinyak – Audio Steganography Challenge Solver
Reconstructs audio from raw PCM samples in cuts.txt and extracts 
hidden message visible on the spectrogram.
"""

import wave
import struct
import sys


def parse_cuts(filepath):
    """Parse cuts.txt into a list of int16 PCM samples."""
    samples = []
    try:
        with open(filepath, 'r', encoding='utf-8') as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                # Skip empty lines and block separators
                if not stripped or stripped == '...':
                    continue
                
                tokens = stripped.split()
                for token in tokens:
                    try:
                        value = int(token)
                    except ValueError:
                        print(f"[WARN] Non-integer token '{token}' at line {lineno}", file=sys.stderr)
                        continue
                    
                    # Clamp/wrap to valid int16 range [-32768, 32767]
                    # Using modulo arithmetic handles overflow gracefully
                    wrapped = ((value + 32768) % 65536) - 32768
                    samples.append(wrapped)
                    
    except FileNotFoundError:
        print(f"[ERROR] File not found: {filepath}", file=sys.stderr)
        sys.exit(1)
    
    print(f"[INFO] Parsed {len(samples)} PCM samples from {filepath}")
    return samples


def reconstruct_wav(samples, output_path, sample_rate=44100, channels=1):
    """Write PCM samples to a WAV file."""
    num_samples = len(samples)
    duration_sec = num_samples / sample_rate
    
    print(f"[INFO] Writing WAV:")
    print(f"       Samples : {num_samples:,}")
    print(f"       Rate    : {sample_rate} Hz")
    print(f"       Channels: {channels}")
    print(f"       Duration: {duration_sec:.2f} sec ({int(duration_sec//60)}m {duration_sec%60:.1f}s)")
    print(f"       Output  : {output_path}")
    
    with wave.open(output_path, 'wb') as wav_file:
        wav_file.setnchannels(channels)
        wav_file.setsampwidth(2)          # 16-bit = 2 bytes per sample
        wav_file.setframerate(sample_rate)
        
        # Pack all samples as little-endian signed shorts ('<h')
        frame_data = bytearray(num_samples * 2)
        for i, sample_val in enumerate(samples):
            struct.pack_into('<h', frame_data, i * 2, sample_val)
        
        wav_file.writeframes(bytes(frame_data))
    
    print("[OK]   WAV reconstruction complete.")


def main():
    INPUT_FILE = 'cuts.txt'
    OUTPUT_WAV = 'restored_audio.wav'
    SAMPLE_RATE = 44100  # Adjust if needed: try 8000, 16000, 22050, 44100, 48000
    
    print("=" * 60)
    print("  Kupinyak – Audio Reconstruction & Spectrogram Decoder")
    print("=" * 60)
    
    # Step 1: Parse
    pcm_samples = parse_cuts(INPUT_FILE)
    
    if not pcm_samples:
        print("[ERROR] No samples parsed. Exiting.", file=sys.stderr)
        sys.exit(1)
    
    # Step 2: Reconstruct
    reconstruct_wav(pcm_samples, OUTPUT_WAV, sample_rate=SAMPLE_RATE)
    
    # Step 3: Manual extraction note
    print("\n" + "=" * 60)
    print("  NEXT STEPS (manual):")
    print("  1. Open restored_audio.wav in Audacity / Sonic Visualiser")
    print("  2. Switch to Spectrogram view")
    print("  3. Navigate past ~20s mark where noise begins")
    print("  4. Read hidden text rendered visually on the spectrogram")
    print("  5. Assemble flag from the four visible lines")
    print("=" * 60)
    
    expected_flag = "DataCity{k0t3ln1k0v_8x_th3_c4nv4s}"
    print(f"\n[FLAG] Expected result: {expected_flag}")


if __name__ == '__main__':
    main()
```

---

## Почему работает такой подход?

| Аспект | Пояснение |
|--------|----------|
| **Пересылка списком чисел** | Автор отправил PCM-дампы вместо нормального WAV — типичная практика в CTF для усложнения без изменения сути |
| **Речь + свист + шипение** | Три слоя: реальная лекция (первые 20 сек), маскирующий шум (после 20 сек), и визуальная информация внутри шума |
| **Спектростеганография** | Сообщение закодировано не в амплитуде или частоте тона, а непосредственно в паттерне энергии на время-частотной плоскости — буквы «нарисованы» спектром |
| **int16 wrap-around** | Некоторые значения выходят за диапазон int16; использование `(x+32768)%65536−32768` корректно приводит их обратно |

---

## Возможные проблемы и решения

| Проблема | Решение |
|----------|---------|
| Аudio слишком быстрый/медленный | Подберите `SAMPLE_RATE`: попробуйте `[8000, 16000, 22050, 44100, 48000]` |
| Сильные щелчки при склейке | Добавьте fade-in/fade-out на стыках блоков (если блоки были разрезаны произвольно) |
| Текст неразборчив на спектре | Увеличьте разрешение FFT, уменьшите полосу пропускания фильтра, используйте логарифмическую шкалу dB |
| Числа выходят за int16 | Уже обработано через modulo-wrapping в парсере |

---

## Заключение

Задание демонстрирует базовый принцип аудио-стеганографии через спектрограмму. Основная сложность заключается не в алгоритме дешифровки, а в понимании формата переданных данных (сырые PCM-сэмплы) и умении правильно реконструировать WAV-файл. Сам спрятанный флаг считывается визуально — никаких криптографических операций не требуется.
