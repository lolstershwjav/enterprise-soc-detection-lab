"""Optional: render the actual replay evaluation figures (requires matplotlib)."""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
ROOT=Path(__file__).resolve().parent
m=json.loads((ROOT/"metrics.json").read_text())
fig,axs=plt.subplots(1,2,figsize=(10,4.5),facecolor="#f4f7fa")
fig.suptitle("SOC detection replay | Synthetic case evaluation",fontsize=16,fontweight="bold",color="#172b40")
for ax in axs:
    ax.set_facecolor("#f4f7fa")
    ax.spines[["top","right","left"]].set_visible(False)
    ax.tick_params(length=0,labelcolor="#172b40")
names=["True positive","False positive","True negative","False negative"]
vals=[m[k] for k in ["tp","fp","tn","fn"]]
axs[0].barh(names,vals,color=["#1d6581","#d79732","#548d79","#be5555"])
axs[0].invert_yaxis()
axs[0].set_xlim(0,max(vals)+4)
axs[0].bar_label(axs[0].containers[0],padding=4)
axs[0].set_title("Case outcomes (n=33)",loc="left")
metrics=["Precision","Recall","F1","False-positive rate"]
values=[m[k]*100 for k in ["precision","recall","f1","false_positive_rate"]]
axs[1].barh(metrics,values,color=["#1d6581","#1d6581","#1d6581","#d79732"])
axs[1].invert_yaxis()
axs[1].set_xlim(0,118)
axs[1].bar_label(axs[1].containers[0],fmt="%.1f%%",padding=4)
axs[1].set_title("Case-level metrics",loc="left")
fig.text(.5,.015,"Author-designed fictional records; not production detection efficacy.",ha="center",color="#53697e")
fig.tight_layout(rect=[0,.06,1,.9],w_pad=3)
fig.savefig(ROOT/"evaluation.png",dpi=130,bbox_inches="tight")
