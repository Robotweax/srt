#include <string>

extern "C" int robotweax_pkgconfig_probe(int size)
{
    const std::string payload(static_cast<std::size_t>(size), 's');
    return payload.at(0) == 's' ? 0 : 1;
}
