import { onUnmounted, ref } from 'vue'

// Each button owns its transient success label, not a global floating toast.
// A later click or changed endpoint invalidates older asynchronous feedback.
export function useCopyFeedback(copy:(value:string)=>Promise<boolean>) {
  const copied=ref(false)
  let generation=0, timer:number|undefined
  function resetCopy(){
    generation++
    if(timer!==undefined)window.clearTimeout(timer)
    timer=undefined
    copied.value=false
  }
  async function copyValue(value:string){
    resetCopy()
    const current=generation
    if(await copy(value)&&current===generation){
      copied.value=true
      timer=window.setTimeout(()=>{if(current===generation)resetCopy()},1600)
    }
  }
  onUnmounted(resetCopy)
  return {copied,copyValue,resetCopy}
}
