"""Retain the authors' network builder; adapt its legacy runtime imports to Keras 3."""
import argparse, ast, json, random
from pathlib import Path
import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, accuracy_score
from sklearn.tree import export_text
from trustee import ClassificationTrustee
import tensorflow as tf
from tensorflow.keras import backend as K
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Conv2D, Dropout, Activation, GlobalMaxPooling2D, Flatten, Dense
from tensorflow.keras.optimizers import Adam

FEATURES="time ip_length highest_layer ip_flags protocols tcp_length tcp_ack tcp_flags tcp_window udp_length icmp_type".split()
def compileModel(model, lr):
    model.compile(optimizer=Adam(learning_rate=lr), loss="binary_crossentropy")

def builder(root):
    source=ast.parse((Path(root)/"lucid_cnn.py").read_text())
    node=next(n for n in source.body if isinstance(n,ast.FunctionDef) and n.name=="Conv2DModel")
    scope=dict(globals())
    exec(compile(ast.Module(body=[node],type_ignores=[]), "upstream_builder","exec"),scope)
    return scope[node.name]

class Expert:
    def __init__(self,model,shape):
        self.model,self.shape=model,shape
    def predict(self,rows):
        data=np.asarray(rows,dtype=np.float32).reshape((-1,*self.shape,1))
        return np.concatenate([(self.model(x,training=False).numpy().ravel()>0.5).astype(int) for x in np.array_split(data,max(1,(len(data)+511)//512))])

def scores(y,pred):
    tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
    return dict(n=len(y),tn=tn,fp=fp,fn=fn,tp=tp,accuracy=accuracy_score(y,pred),f1=f1_score(y,pred,zero_division=0),fpr=(fp/(tn+fp) if tn+fp else None),recall=(tp/(tp+fn) if tp+fn else None))

def fit(data,root,seed,removed=()):
    tf.keras.utils.set_random_seed(seed)
    rng=np.random.default_rng(seed)
    x=data["train"].copy()
    val=data["val"].copy()
    x[:,:,list(removed)]=0
    val[:,:,list(removed)]=0
    model=builder(root)("LUCID",(*x.shape[1:],1),x.shape[-1],learning_rate=.01)
    expert=Expert(model,x.shape[1:])
    best=-1
    best_epoch=0
    for epoch in range(45):
        for ids in np.array_split(rng.permutation(len(x)), max(1,(len(x)+127)//128)):
            model.train_on_batch(x[ids,...,None],data["train_y"][ids])
        f1=f1_score(data["val_y"],expert.predict(val),zero_division=0)
        if f1>best:
            best,best_epoch,weights=f1,epoch+1,model.get_weights()
        if epoch+1-best_epoch>=10: break
    model.set_weights(weights)
    return expert,best_epoch

def run(a):
    data=np.load(a.source)
    other=np.load(a.external)
    model,epoch=fit(data,a.repo,a.seed)
    result=dict(seed=a.seed,source=a.source,external=a.external,selected_epoch=epoch)
    predictions=model.predict(data["test"])
    result["internal"]=scores(data["test_y"],predictions)
    result["transfer"]=scores(other["test_y"],model.predict(other["test"]))
    x=data["train"]
    result["split_counts"]={s:np.bincount(data[s+"_y"],minlength=2).tolist() for s in ["train","val","test"]}
    result["median_first_ip_length"]={str(c):float(np.median(x[data["train_y"]==c,0,1])*65536) for c in [0,1] if np.any(data["train_y"]==c)}
    model.model.save(a.out+".keras")
    rows=x.reshape(len(x),-1)
    held=data["test"].reshape(len(predictions),-1)
    assert np.array_equal(predictions,model.predict(held))
    np.random.seed(a.seed)
    random.seed(a.seed)
    audit=ClassificationTrustee(model)
    audit.fit(rows,data["train_y"],num_iter=6,num_stability_iter=3,samples_size=.40,top_k=5)
    full,tree,agreement,reward=audit.explain(top_k=5)
    names=[f"pkt{i+1}_{name}" for i in range(x.shape[1]) for name in FEATURES]
    tree.tree_.feature[tree.tree_.children_left == -1] = -2
    Path(a.out+"-tree.txt").write_text(export_text(tree,feature_names=names,decimals=7))
    result["tree"]={}
    result["trustee_stability"]=float(agreement)
    result["trustee_reward"]=float(reward)
    for name,t in [("full",full),("pruned",tree)]:
        labels=t.predict(held)
        result["tree"][name]=dict(agreement=accuracy_score(predictions,labels),against_cnn=scores(predictions,labels),against_labels=scores(data["test_y"],labels),leaves=int(t.get_n_leaves()),depth=int(t.get_depth()))
    importance=full.feature_importances_.reshape(x.shape[1:]).sum(axis=0)
    order=[i for i in importance.argsort()[::-1] if importance[i]>0][:2]
    result["ablated_families"]=[FEATURES[i] for i in order]
    reduced,_=fit(data,a.repo,a.seed,order)
    for name,source in [("ablated_internal",data),("ablated_transfer",other)]:
        test=source["test"].copy()
        test[:,:,order]=0
        result[name]=scores(source["test_y"],reduced.predict(test))
    Path(a.out+".json").write_text(json.dumps(result,indent=2))

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for arg in ["source","external","out","repo"]: parser.add_argument(arg)
    parser.add_argument("--seed",type=int,default=1)
    run(parser.parse_args())
