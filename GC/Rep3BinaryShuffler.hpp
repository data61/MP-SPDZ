/*
 * Rep3BinaryShuffler.hpp
 *
 */

#ifndef GC_REP3BINARYSHUFFLER_HPP_
#define GC_REP3BINARYSHUFFLER_HPP_

#include "Rep3BinaryShuffler.h"
#include "ShareThread.h"
#include "Protocols/SecureShuffle.hpp"
#include "Protocols/Rep3Shuffler.hpp"

#include <numeric>

namespace GC
{

template<class T>
void Rep3BinaryShuffler<T>::generate(size_t n,
        const vector<shuffle_type*>& shuffles, bool)
{
    auto protocol = ShareThread<T>::s().protocol;
    assert(protocol);
    Rep3Shuffler<T> shuffler(*protocol);
    for (auto shuffle : shuffles)
        shuffler.generate(n, *shuffle);
}

template<class T>
void Rep3BinaryShuffler<T>::apply(StackedVector<T>& S,
        shuffle_type& shuffle, const BaseInstruction& instruction)
{
    CODE_LOCATION
    auto protocol = ShareThread<T>::s().protocol;
    assert(protocol);
    auto& args = instruction.get_start();
    assert(args.size() % 2 == 1);
    assert(args[2] < 2);

    size_t unit_size = (args.size() - 3) / 2;
    size_t n = args[0] / unit_size;
    assert(unit_size <= size_t(T::default_length));

    if (shuffle[0].empty())
        throw runtime_error("shuffle has been deleted");
    if (shuffle[0].size() != n)
        throw runtime_error("wrong shuffle size");

    StackedVector<T> elements(n);
    ArgVector trans_args(n + unit_size);
    iota(trans_args.begin(), trans_args.begin() + n, 0);
    for (size_t i = 0; i < unit_size; i++)
        trans_args[n + i] = args[4 + 2 * i];
    T::trans(elements, S, n, trans_args);

    // worker threads only run arithmetic shuffles
    vector<ShuffleTuple<shuffle_type>> shuffles = {{n, 0, 0, 1, shuffle,
            bool(args[2])}};
    Rep3Shuffler<T>(*protocol).apply_multiple(elements, shuffles, false);

    for (size_t i = 0; i < unit_size; i++)
        trans_args[i] = args[3 + 2 * i];
    iota(trans_args.begin() + unit_size, trans_args.end(), 0);
    T::trans(S, elements, unit_size, trans_args);
}

} /* namespace GC */

#endif /* GC_REP3BINARYSHUFFLER_HPP_ */
