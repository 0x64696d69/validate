cmake_minimum_required(VERSION 3.14)
project(reg77_client)

# Set this via: cmake .. -DDynamoRIO_DIR=/path/to/dynamorio/cmake
find_package(DynamoRIO REQUIRED)

add_library(reg77_client SHARED reg77_client.c)
configure_DynamoRIO_client(reg77_client)

add_library(reg77_locator_client SHARED reg77_locator_client.c)
configure_DynamoRIO_client(reg77_locator_client)

use_DynamoRIO_extension(reg77_client drmgr)
use_DynamoRIO_extension(reg77_client drwrap)
use_DynamoRIO_extension(reg77_locator_client drmgr)
use_DynamoRIO_extension(reg77_locator_client drwrap)
