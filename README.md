# bstu-cipher

Учебная библиотека на C для шифрования и расшифрования данных. В ней есть обычный шифр Виженера, Виженер со сцеплением и учебный шифр на сети Фейстеля.

## Сборка

Нужны CMake 3.16 или новее и компилятор с поддержкой C11. Из папки репозитория выполните:

```sh
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

На Windows можно запустить `build/Release/cipher_cli.exe` (Visual Studio) или `build/cipher_cli.exe` (Ninja). Для примера выберите Виженера, зашифрование и латинский алфавит. Введите ключ `BC` и текст `ABC`. Результат в HEX — `424444`.

## Подключение к своей программе

Поместите каталог `bstu-cipher` рядом с `CMakeLists.txt` вашего проекта. Если цель вашей программы называется `app`, добавьте после её объявления:

```cmake
add_subdirectory(bstu-cipher)
target_link_libraries(app PRIVATE cipher_static)
```

В коде подключите `cipher.h` и заполните `CipherRequest` параметрами шифра, операцией и входными байтами. Вызовите `cipher_get_result_size`, чтобы узнать размер выходного буфера, затем передайте этот буфер в `cipher_transform`. Обе функции при успехе возвращают `CIPHER_OK`.
