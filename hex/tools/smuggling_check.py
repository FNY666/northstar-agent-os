"""Request smuggling CL.TE / TE.CL judge."""
def judge(cl_te,te_cl):
    if cl_te or te_cl: return "hit"
    return "miss"
