const crypto = require('crypto');

class MerkleTree {
  constructor() {
    this.leaves = [];
    this.levels = [];
  }

  static hashLeaf(data) {
    const buf = Buffer.alloc(1 + data.length);
    buf[0] = 0x00;
    Buffer.from(data).copy(buf, 1);
    return crypto.createHash('sha256').update(buf).digest();
  }

  static hashChildren(left, right) {
    const buf = Buffer.alloc(1 + left.length + right.length);
    buf[0] = 0x01;
    left.copy(buf, 1);
    right.copy(buf, 1 + left.length);
    return crypto.createHash('sha256').update(buf).digest();
  }

  addLeaf(leafData) {
    const leafHash = MerkleTree.hashLeaf(leafData);
    this.leaves.push(leafHash);
    this._rebuild();
    return this.leaves.length - 1;
  }

  addLeaves(leavesData) {
    const indices = [];
    for (const data of leavesData) {
      const leafHash = MerkleTree.hashLeaf(data);
      this.leaves.push(leafHash);
      indices.push(this.leaves.length - 1);
    }
    this._rebuild();
    return indices;
  }

  _rebuild() {
    this.levels = [];
    if (this.leaves.length === 0) {
      return;
    }

    this.levels.push([...this.leaves]);
    let currentLevel = this.levels[0];

    while (currentLevel.length > 1) {
      const nextLevel = [];
      for (let i = 0; i < currentLevel.length; i += 2) {
        if (i + 1 < currentLevel.length) {
          nextLevel.push(MerkleTree.hashChildren(currentLevel[i], currentLevel[i + 1]));
        } else {
          nextLevel.push(currentLevel[i]);
        }
      }
      this.levels.push(nextLevel);
      currentLevel = nextLevel;
    }
  }

  getRoot() {
    if (this.leaves.length === 0) {
      return crypto.createHash('sha256').update(Buffer.alloc(0)).digest();
    }
    return this.levels[this.levels.length - 1][0];
  }

  getSize() {
    return this.leaves.length;
  }

  getLeafHash(index) {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(`Leaf index ${index} out of range`);
    }
    return this.leaves[index];
  }

  getAuditProof(index, treeSize = null) {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(`Leaf index ${index} out of range`);
    }

    const size = treeSize !== null ? treeSize : this.leaves.length;
    if (size > this.leaves.length) {
      throw new Error(`Tree size ${size} exceeds actual size ${this.leaves.length}`);
    }
    if (index >= size) {
      throw new Error(`Leaf index ${index} out of range for tree size ${size}`);
    }

    const proof = [];
    let nodeIndex = index;
    let levelSize = size;
    let levelIdx = 0;

    while (levelSize > 1) {
      const level = this.levels[levelIdx];
      if (!level) break;

      const siblingIndex = (nodeIndex % 2 === 0) ? nodeIndex + 1 : nodeIndex - 1;

      if (siblingIndex < Math.min(levelSize, level.length)) {
        proof.push(level[siblingIndex]);
      }

      nodeIndex = Math.floor(nodeIndex / 2);
      levelSize = Math.ceil(levelSize / 2);
      levelIdx++;
    }

    return proof;
  }

  getAuditProofByHash(leafHash, treeSize = null) {
    const index = this.leaves.findIndex(h => h.equals(leafHash));
    if (index === -1) {
      throw new Error('Leaf hash not found in tree');
    }
    return {
      index,
      proof: this.getAuditProof(index, treeSize),
    };
  }

  getConsistencyProof(firstSize, secondSize) {
    if (firstSize < 0 || secondSize < 0) {
      throw new Error('Tree sizes must be non-negative');
    }
    if (firstSize > secondSize) {
      throw new Error('First size must be <= second size');
    }
    if (secondSize > this.leaves.length) {
      throw new Error(`Second size ${secondSize} exceeds actual size ${this.leaves.length}`);
    }
    if (firstSize === secondSize) {
      return [];
    }
    if (firstSize === 0) {
      return [this.getRootAtSize(secondSize)];
    }

    const proof = [];
    let m = firstSize - 1;
    let n = secondSize - 1;

    while (m !== n) {
      const k = Math.floor(Math.log2(n));
      const twoK = 1 << k;

      if (m < twoK) {
        const node = this._getSubtreeNode(twoK, n, secondSize);
        if (node) {
          proof.push(node);
        }
        n = twoK - 1;
      } else {
        const node = this._getSubtreeNode(0, twoK - 1, secondSize);
        if (node) {
          proof.push(node);
        }
        m -= twoK;
        n -= twoK;
      }
    }

    proof.push(this._getSubtreeNode(0, m, secondSize));
    return proof;
  }

  _getSubtreeNode(l, r, size) {
    if (r >= size) {
      r = size - 1;
    }
    if (l > r) return null;

    const width = r - l + 1;
    let currentL = l;
    let currentR = r;
    let hash = null;

    while (currentL <= currentR) {
      const subtreeWidth = currentR - currentL + 1;
      const k = Math.floor(Math.log2(subtreeWidth));
      const twoK = 1 << k;
      const alignedL = Math.floor(currentL / twoK) * twoK;

      if (alignedL + twoK - 1 <= currentR) {
        const node = this._getPerfectSubtreeNode(alignedL, twoK);
        if (node) {
          if (hash === null) {
            hash = node;
          } else {
            hash = MerkleTree.hashChildren(node, hash);
          }
        }
        currentL = alignedL + twoK;
      } else {
        const node = this._getPerfectSubtreeNode(alignedL, twoK);
        if (node) {
          if (hash === null) {
            hash = node;
          } else {
            hash = MerkleTree.hashChildren(node, hash);
          }
        }
        currentL = alignedL + twoK;
      }
    }

    return hash;
  }

  _getPerfectSubtreeNode(start, width) {
    if (this.levels.length === 0) return null;
    const level = Math.floor(Math.log2(width));
    const levelIdx = Math.floor(start / width);
    const levelNodes = this.levels[level];
    if (levelNodes && levelIdx < levelNodes.length) {
      return levelNodes[levelIdx];
    }
    return null;
  }

  getRootAtSize(size) {
    if (size === 0) {
      return crypto.createHash('sha256').update(Buffer.alloc(0)).digest();
    }
    if (size > this.leaves.length) {
      throw new Error(`Size ${size} exceeds actual size ${this.leaves.length}`);
    }

    const proof = [];
    let nodeIndex = 0;
    let levelSize = size;
    let levelIdx = 0;

    let root = null;

    while (levelSize > 0) {
      const level = this.levels[levelIdx];
      if (!level) break;

      if (levelSize % 2 === 1) {
        const node = level[nodeIndex];
        if (root === null) {
          root = node;
        } else {
          root = MerkleTree.hashChildren(node, root);
        }
      }

      nodeIndex = Math.floor(nodeIndex / 2);
      levelSize = Math.floor(levelSize / 2);
      levelIdx++;
    }

    return root || this.getRoot();
  }

  static verifyAuditProof(leafHash, proof, root, index, treeSize) {
    let computed = leafHash;
    let idx = index;
    let size = treeSize;

    for (const sibling of proof) {
      if (idx % 2 === 0) {
        if (idx + 1 < size) {
          computed = MerkleTree.hashChildren(computed, sibling);
        }
      } else {
        computed = MerkleTree.hashChildren(sibling, computed);
      }
      idx = Math.floor(idx / 2);
      size = Math.ceil(size / 2);
    }

    return computed.equals(root);
  }

  static verifyConsistencyProof(firstSize, secondSize, firstRoot, secondRoot, proof) {
    if (firstSize === 0) {
      return proof.length > 0 && proof[proof.length - 1].equals(secondRoot);
    }
    if (firstSize === secondSize) {
      return firstRoot.equals(secondRoot);
    }

    let m = firstSize - 1;
    let n = secondSize - 1;
    let fr = firstRoot;
    let sr = firstRoot;
    let proofIdx = 0;

    while (m !== n) {
      const k = Math.floor(Math.log2(n));
      const twoK = 1 << k;

      if (m < twoK) {
        if (proofIdx >= proof.length) return false;
        sr = MerkleTree.hashChildren(proof[proofIdx], sr);
        n = twoK - 1;
      } else {
        if (proofIdx >= proof.length) return false;
        fr = MerkleTree.hashChildren(fr, proof[proofIdx]);
        sr = MerkleTree.hashChildren(sr, proof[proofIdx]);
        m -= twoK;
        n -= twoK;
      }
      proofIdx++;
    }

    if (proofIdx >= proof.length) return false;
    if (!fr.equals(proof[proofIdx])) return false;

    sr = MerkleTree.hashChildren(sr, proof[proofIdx]);
    proofIdx++;

    while (proofIdx < proof.length) {
      sr = MerkleTree.hashChildren(proof[proofIdx], sr);
      proofIdx++;
    }

    return fr.equals(firstRoot) && sr.equals(secondRoot);
  }
}

module.exports = MerkleTree;
