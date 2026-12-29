    # Accept any order of the exact canonical pretty-printed fields (including
    # serde_json Value's sorted layout written by the web updater). Do not
    # interpret escapes, accept duplicate/unknown keys, or change the receipt.
    # The independent second pass validates every value and the original size.
    bytes=$(LC_ALL=C awk '
      function bad(){failed=1;exit 1}
      function field(line,indent,allowed,seen,values,  pos,key,value){
        if(index(line,indent "\"")!=1)bad()
        pos=index(substr(line,length(indent)+2),"\"")
        if(!pos)bad()
        key=substr(line,length(indent)+2,pos-1)
        if(!(key in allowed)||key in seen)bad()
        if(substr(line,length(indent)+pos+2,2)!=": ")bad()
        value=substr(line,length(indent)+pos+4)
        if(value=="")bad()
        seen[key]=1
        values[key]=value
        return key
      }
      BEGIN{
        split("version relay root name sha256 allow_write allow_remote_https commands os_user_grant",top_order," ")
        split("access_mode consent_version consent_subject cwd relay_origin",grant_order," ")
        for(i=1;i<=9;i++)top_allowed[top_order[i]]=1
        for(i=1;i<=5;i++)grant_allowed[grant_order[i]]=1
        top_more=1;grant_more=1
      }
      NR==1{if($0!="{")bad();next}
      in_grant{
        if($0=="  }"||$0=="  },"){
          if(grant_count!=5||grant_more)bad()
          in_grant=0;top_more=($0=="  },");next
        }
        if(!grant_more)bad()
        k=field($0,"    ",grant_allowed,grant_seen,grant_values)
        grant_more=(substr(grant_values[k],length(grant_values[k]),1)==",")
        if(grant_more)grant_values[k]=substr(grant_values[k],1,length(grant_values[k])-1)
        grant_count++;next
      }
      $0=="}"{if(top_more||top_count!=9||closed)bad();closed=1;next}
      {
        if(closed||!top_more)bad()
        k=field($0,"  ",top_allowed,top_seen,top_values);top_count++
        if(k=="os_user_grant"){
          if(top_values[k]!="{")bad()
          in_grant=1;next
        }
        top_more=(substr(top_values[k],length(top_values[k]),1)==",")
        if(top_more)top_values[k]=substr(top_values[k],1,length(top_values[k])-1)
      }
      END{
        if(failed||NR!=17||!closed||in_grant||top_count!=9||grant_count!=5)exit 1
        print "{"
        for(i=1;i<=8;i++){k=top_order[i];print "  \"" k "\": " top_values[k] ","}
        print "  \"os_user_grant\": {"
        for(i=1;i<=5;i++){k=grant_order[i];print "    \"" k "\": " grant_values[k] (i<5?",":"")}
        print "  }";print "}"
      }
    ' "$receipt" |
