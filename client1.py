"""SNTP Клиент

Зачем он нам, если есть системные утилиты?
Потому что утилита Windows (w32tm) стучится только на порт 123
Если мы захотим запустить наш сервер на порту например 5051 (чтобы не отключать службу w32time)
система нас туда просто не пустит. А наш клиент на питоне - пустит куда угодно

Как запускать:
Просто проверить сервер на локальном 5051 порту:
   python client.py -p 5051
Проверить сервер, запущенный на другом компьютере по Wi-Fi:
   python client.py -i 192.168.1.15 -p 5051

Ключи запуска:
   -i (--ip): IP-адрес сервера (по умол.   127.0.0.1)
   -p (--port): порт сервера (по умол.    123)
"""

import socket
import struct
import time
import argparse


def check_time(ip, port):
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Ставим таймаут. Если сервер упал или нас заблокировал файрвол
    # будет ошибка через 3 сек, не будем висеть вечно
    client_socket.settimeout(3)

    # Собираем запрос
    # Пакет должен быть строго 48 байт
    # Первый байт b'\x23' в бинарном виде это 00 100 011: LI=0, Версия=4, Режим=3 (Клиент)
    # Остальные 47 байт забиваем нулями, серверу от нас нужно только узнать, что мы клиент
    request_packet = b'\x23' + b'\x00' * 47
    print(f"Отправляем UDP пакет на {ip}:{port}...")
    try:
        #локальное время когда отправляем
        t1 = time.time()
        client_socket.sendto(request_packet, (ip, port))
        response_packet, addr = client_socket.recvfrom(512)
        #время как только получили ответ
        t4 = time.time()
        print("Ответ получен.\n")
        # Парсим ответ. Нам нужны две метки чтобы посчитать сетевую задержку
        # время когда сервер получил наш запрос (с 32 по 40 байт)
        t2_sec, t2_frac = struct.unpack('!II', response_packet[32:40])
        # время когда сервер отправил ответ (с 40 по 48 байт)
        t3_sec, t3_frac = struct.unpack('!II', response_packet[40:48])

        t2 = t2_sec + (t2_frac / (2 ** 32)) - 2208988800
        t3 = t3_sec + (t3_frac / (2 ** 32)) - 2208988800

        # считаем задержку сети по формуле
        delay = (t4 - t1) - (t3 - t2)

        # считаем на сколько нас обманули очищая от задержки сети
        offset = ((t2 - t1) + (t3 - t4)) / 2 #На сколько секунд часы сервера отличаются от наших
        # Красивый вывод - time.ctime переведет миллиарды секунд в нормальную дату
        print("------------------------")
        print(f"Время сервера: {time.ctime(t3)}")
        print(f"Моё время:     {time.ctime(time.time())}")
        print(f"Разница:       {offset:.2f} сек")
        print(f"Задержка сети: {delay:.4f} сек")
        print("------------------------")
    except socket.timeout:
        print("Таймаут!")
    except Exception as e:
        print(f"Ошибка: {e}")
    finally:
        client_socket.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("-i", "--ip", type=str, default="127.0.0.1")
    parser.add_argument("-p", "--port", type=int, default=123)
    args = parser.parse_args()
    check_time(args.ip, args.port)