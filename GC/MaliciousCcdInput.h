/*
 * MaliciousCcdInput.h
 *
 */

#ifndef GC_MALICIOUSCCDINPUT_H_
#define GC_MALICIOUSCCDINPUT_H_

#include "Protocols/ReplicatedInput.h"

namespace GC
{

template<class T>
class MaliciousCcdInput : public InputBase<T>
{
    Player& P;
    DataPositions usage;
    typename T::LivePrep prep;
    ShamirInput<T> shamir_input;
    typename T::Protocol protocol;
    vector<IteratorVector<T>> inputs;
    vector<unsigned> expected;
    MaliciousShamirMC<T> protocol_MC, my_MC;

public:
    MaliciousCcdInput(typename T::MAC_Check& MC, Preprocessing<T>&, Player& P) :
            P(P), prep(usage), shamir_input(MC, prep, P), protocol(P)
    {
        prep.init_honest(P);
        inputs.resize(P.num_players());
        expected.resize(P.num_players());
        protocol.init(prep, protocol_MC);
    }

    MaliciousCcdInput(SubProcessor<T>& proc, typename T::MAC_Check& MC) :
            MaliciousCcdInput(MC, proc.DataF, proc.P)
    {
    }

    MaliciousCcdInput(SubProcessor<T>* proc, Player&) :
            MaliciousCcdInput(
                    proc ? *proc : throw runtime_error("undefined processor"), proc->MC)
    {
    }

    void reset(int player)
    {
        shamir_input.reset_all(P);
        inputs.at(player).clear();
        expected.at(player) = 0;
    }

    void add_mine(const typename T::open_type& input, int = -1)
    {
        shamir_input.add_mine(input);
        expected.at(P.my_num()) += 1;
    }

    void add_other(int player, int = -1)
    {
        shamir_input.add_other(player);
        expected.at(player) += 1;
    }

    void exchange()
    {
        unsigned total = sum(expected);
        shamir_input.exchange();
        protocol_MC.init_open(P, total);
        my_MC.init_open(P, total);
        protocol.init_mul();

        for (int i = 0; i < P.num_players(); i++)
        {
            for (unsigned j = 0; j < expected.at(i); j++)
            {
                auto x = shamir_input.finalize(i);
                protocol.prepare_mul(x, x + T::constant(1, P.my_num()));
                inputs.at(i).push_back(x);
            }

            inputs.at(i).reset();
        }

        protocol.exchange();
        protocol.check();
        vector<T> to_check;

        for (unsigned j = 0; j < total; j++)
        {
            auto x = protocol.finalize_mul();
            to_check.push_back(x);
        }

        my_MC.CheckFor(0, to_check, P);
    }

    T finalize_mine()
    {
        return inputs.at(P.my_num()).next();
    }

    void finalize_other(int player, T& target, octetStream&, int = -1)
    {
        target = inputs.at(player).next();
    }

    void send_mine()
    {
        throw not_implemented();
    }
};

} /* namespace GC */

#endif /* GC_MALICIOUSCCDINPUT_H_ */
