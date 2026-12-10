/*
 * Rep3BinaryShuffler.h
 *
 */

#ifndef GC_REP3BINARYSHUFFLER_H_
#define GC_REP3BINARYSHUFFLER_H_

#include "Protocols/Rep3Shuffler.h"

namespace GC
{

template<class T>
class Rep3BinaryShuffler
{
public:
    typedef typename Rep3Shuffler<T>::shuffle_type shuffle_type;
    typedef ShuffleStore<shuffle_type> store_type;

    void generate(size_t n, const vector<shuffle_type*>& shuffles,
            bool full = false);

    void apply(StackedVector<T>& S, shuffle_type& shuffle,
            const BaseInstruction& instruction);
};

} /* namespace GC */

#endif /* GC_REP3BINARYSHUFFLER_H_ */
