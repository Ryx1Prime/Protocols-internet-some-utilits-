"""
SNTP Сервер с подменой времени

КАК ТЕСТИРОВАТЬ ЛОКАЛЬНО:
1. Linux:
   Порт 123 системный, нужен sudo
   Запуск: sudo python3 sntp.py -d 10
   Проверка: ntpdate -d -q localhost

2. Windows:
   Порт 123 занят системной службой (w32time)
   Сначала отключаем её (в cmd от администратора): net stop w32time
   Запуск: python sntp.py -d 10
   Проверка: w32tm /stripchart /computer:127.0.0.1 /dataonly /samples:3
   (Не забыть потом вернуть!!
    net start w32time)

КАК ТЕСТИРОВАТЬ С ДРУГИХ КОМПЬЮТЕРОВ ПО WI-FI (Без скрипта client.py):
Любой компьютер в сети может получить наше время системными утилитами, НО есть 3 правила:
1) Наш сервер должен быть запущен СТРОГО на порту 123 (как я понял w32tm стучится только туда, если захотим куда то ещё, то будет ошибка)
2) В запросе нужно указывать наш локальный IP (например, 192.168.1.15), а не localhost
3) Брандмауэр Windows на компьютере с сервером должен разрешать входящие UDP-пакеты

"""

import socket
import struct
import time
import argparse
from concurrent.futures import ThreadPoolExecutor


def get_vremya_s_smesh(smeshenie):
    # Берем системное время, добавляем смещение (наш обман)
    # И прибавляем 2208988800 так как Unix-системы (и Python) считают время с 1 января 1970 года. А вот создатели протокола NTP
    # решили считать с 1 января 1900 года
    current_time = time.time() + smeshenie + 2208988800
    # NTP делит время на 64 бита: 32 под целые секунды, 32 под доли
    seconds_int = int(current_time)
    # Доли умножаем на 2^32, чтобы они заполнили все 32 бита (растягиваем дробь)
    fraction_part = int((current_time - seconds_int) * (2 ** 32))
    return seconds_int, fraction_part


def handle_client(data, addr, sock, smeshenie):
    try:
        # NTP пакет ровно 48 байт. Если меньше - это не наш, можем даже не обрабатывать
        if len(data) < 48:
            return
        print(f"Подключился клиент с адреса: {addr[0]}")
        # Собираем первый байт:
        # LI=0 (без високосных сек), VN=4 (версия протокола), Mode=4 (режим сервера)
        # Склеиваем в двоичном виде: 00 100 100
        first_byte = 0b00100100
        stratum = 2  # Это обычные серверы в интернете, которые получают время от серверов Stratum 1 через сеть, мы берём время из системы
        poll = 0  # Интервал опроса (не задаем)
        precision = -20  # Точность системных часов (в микросекундах). Это степень двойки (2^-20)
        #сетевые задержки корневого сервера (нам для обмана не критично, ставим нули)
        root_delay = 0
        root_dispersion = 0
        ref_id = 0
        # ВАЖНО!!!: Чтобы клиент принял ответ, мы обязаны вернуть ему точное время
        # когда он отправил свой запрос (Origin Timestamp). Вырезаем его с 40 по 48 байт
        client_sec, client_frac = struct.unpack('!II', data[40:48]) #Origin Timestamp
        recv_sec, recv_frac = get_vremya_s_smesh(smeshenie) # Receive Timestamp
        ref_sec = recv_sec - 120 #Reference Timestamp
        ref_frac = 0
        trans_sec, trans_frac = get_vremya_s_smesh(smeshenie) # Transmit Timestamp
        # Упаковываем всё в бинарную структуру (ровно 48 байт)
        # '!BBBbIII II II II II':
        # ! - сетевой порядок байт (Big-Endian, чтобы все компы понимали одинаково)
        # b - знаковый байт (чтобы наша precision = -20 ушла с минусом, а не сломала пакет)
        # I - 4-байтные числа без знака (Unsigned Int)
        response_packet = struct.pack('!BBBb III II II II II',
                                      first_byte, stratum, poll, precision,
                                      root_delay, root_dispersion, ref_id,
                                      ref_sec, ref_frac,
                                      client_sec, client_frac,
                                      recv_sec, recv_frac,
                                      trans_sec, trans_frac
                                      )
        sock.sendto(response_packet, addr)

    except Exception as e:
        print(f"Ошибка парсинга/сборки пакета: {e}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-d', '--delay', type=int, default=0)
    parser.add_argument('-p', '--port', type=int, default=123)
    args = parser.parse_args()
    # Создаем UDP сокет (NTP работает только поверх UDP, т.к. важна скорость, а не надежность доставки)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # 0.0.0.0 означает "слушать на всех интерфейсах" (чтобы было видно в Wi-Fi)
        sock.bind(('0.0.0.0', args.port))
        print(f"Сервер поднялся на порту {args.port}. Сдвиг времени: {args.delay} сек.")
    except PermissionError:
        print("Ошибка! Запусти через sudo (Linux) или останови w32time (Windows).")
        return
    except Exception as e:
        print(f"ошибка: {e}")
        return
    # Используем пул потоков (требование из задания)
    # Если будет много клиентов, сервер не повиснет, а отдаст задачи свободным потокам
    workers = ThreadPoolExecutor(max_workers=5)
    try:
        while True:
            # Блокируемся и ждем UDP пакеты
            data, addr = sock.recvfrom(512)
            # Отправляем задачу в пул и сразу возвращаемся слушать сеть
            workers.submit(handle_client, data, addr, sock, args.delay)
    except KeyboardInterrupt:
        print("\nОстановка")
    finally:
        sock.close()
        workers.shutdown(wait=False)


if __name__ == "__main__":
    main()