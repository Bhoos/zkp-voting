pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/babyjub.circom";
include "../node_modules/circomlib/circuits/escalarmulfix.circom";
include "../node_modules/circomlib/circuits/escalarmulany.circom";

// Computes the Poseidon Merkle root of `leaf` along the given path.
template MerkleRoot(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth]; // 0 = current node is left child, 1 = right child
    signal output root;

    signal cur[depth + 1];
    signal left[depth];
    signal right[depth];
    component h[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (1 - pathIndices[i]) === 0;
        left[i] <== cur[i] + pathIndices[i] * (pathElements[i] - cur[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (cur[i] - pathElements[i]);
        h[i] = Poseidon(2);
        h[i].inputs[0] <== left[i];
        h[i].inputs[1] <== right[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[depth];
}

// Proves: an eligible voter (leaf in the registration tree) cast exactly one
// valid one-hot vote, correctly encrypted under the election key, and bound
// to a nullifier that prevents double voting without revealing the voter.
template Ballot(depth, nCand) {
    // ---- public inputs (order matters: it is the public-signal order) ----
    signal input root;
    signal input electionId;
    signal input pk[2];
    signal input nullifier;
    signal input c1[nCand][2];
    signal input c2[nCand][2];

    // ---- private inputs ----
    signal input secret;
    signal input trapdoor;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal input vote[nCand];
    signal input rand[nCand];

    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];

    // 1. Eligibility: commitment is in the registration tree.
    component commit = Poseidon(2);
    commit.inputs[0] <== secret;
    commit.inputs[1] <== trapdoor;
    component tree = MerkleRoot(depth);
    tree.leaf <== commit.out;
    for (var i = 0; i < depth; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }
    tree.root === root;

    // 2. One vote per voter: nullifier = Poseidon(secret, electionId).
    component nul = Poseidon(2);
    nul.inputs[0] <== secret;
    nul.inputs[1] <== electionId;
    nul.out === nullifier;

    // 3. Valid ballot: one-hot vector.
    var total = 0;
    for (var i = 0; i < nCand; i++) {
        vote[i] * (1 - vote[i]) === 0;
        total += vote[i];
    }
    total === 1;

    // 4. Correct exponential ElGamal encryption of each entry.
    component rBits[nCand];
    component rG[nCand];
    component rPk[nCand];
    component add[nCand];
    for (var i = 0; i < nCand; i++) {
        rBits[i] = Num2Bits(251);
        rBits[i].in <== rand[i];

        rG[i] = EscalarMulFix(251, BASE8);
        rPk[i] = EscalarMulAny(251);
        for (var b = 0; b < 251; b++) {
            rG[i].e[b] <== rBits[i].out[b];
            rPk[i].e[b] <== rBits[i].out[b];
        }
        rPk[i].p[0] <== pk[0];
        rPk[i].p[1] <== pk[1];

        rG[i].out[0] === c1[i][0];
        rG[i].out[1] === c1[i][1];

        // v*G is either the identity (0,1) or BASE8, since v is a bit.
        add[i] = BabyAdd();
        add[i].x1 <== vote[i] * BASE8[0];
        add[i].y1 <== 1 + vote[i] * (BASE8[1] - 1);
        add[i].x2 <== rPk[i].out[0];
        add[i].y2 <== rPk[i].out[1];
        add[i].xout === c2[i][0];
        add[i].yout === c2[i][1];
    }
}
